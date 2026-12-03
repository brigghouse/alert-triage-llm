"""HTTP service: POST /triage and POST /triage/batch behind an API key.

    TRIAGE_API_KEY=... python -m triage serve [--host 127.0.0.1] [--port 8080]

Settings (environment):
    TRIAGE_API_KEY          required; comma-separated to allow rotation. At least 32 characters each.
    TRIAGE_PROVIDER         offline (default) | anthropic | openai
    TRIAGE_MAX_BODY_BYTES   request size limit, default 262144 (256 KiB)
    TRIAGE_MAX_BATCH        alerts per batch request, default 50
    TRIAGE_MAX_CONCURRENCY  requests triaged at once, default 4; more get 429 instead of queueing
    TRIAGE_CONTEXT          path to an environment context JSON (see offline.Context)

Controls for OWASP LLM10 (unbounded consumption): body size limit, batch limit, a concurrency cap
that sheds load, and the per-field cap in the prompt. Interactive docs are off.
"""

from __future__ import annotations

import hmac
import os
import threading
import time
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import knowledge, llm, log, offline
from .evaluate import Outcome
from .models import TriageResult
from .normalize import normalize

MIN_KEY_LENGTH = 32


@dataclass
class Settings:
    api_keys: tuple[str, ...]
    provider: str = "offline"
    max_body_bytes: int = 256 * 1024
    max_batch: int = 50
    max_concurrency: int = 4
    _gate: threading.BoundedSemaphore = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.api_keys or any(len(k) < MIN_KEY_LENGTH for k in self.api_keys):
            raise ValueError(f"TRIAGE_API_KEY must be set, each key at least {MIN_KEY_LENGTH} characters")
        if self.provider not in {"offline", "anthropic", "openai"}:
            raise ValueError(f"unknown TRIAGE_PROVIDER {self.provider!r}")
        self._gate = threading.BoundedSemaphore(self.max_concurrency)

    @classmethod
    def from_env(cls) -> Settings:
        keys = tuple(k.strip() for k in os.environ.get("TRIAGE_API_KEY", "").split(",") if k.strip())
        return cls(
            api_keys=keys,
            provider=os.environ.get("TRIAGE_PROVIDER", "offline"),
            max_body_bytes=int(os.environ.get("TRIAGE_MAX_BODY_BYTES", str(256 * 1024))),
            max_batch=int(os.environ.get("TRIAGE_MAX_BATCH", "50")),
            max_concurrency=int(os.environ.get("TRIAGE_MAX_CONCURRENCY", "4")),
        )


class TriageResponse(BaseModel):
    result: TriageResult
    latency_ms: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None


class BatchRequest(BaseModel):
    alerts: list[dict[str, Any]] = Field(min_length=1)


class BatchItem(BaseModel):
    index: int
    response: TriageResponse | None = None
    error: str | None = None


class BatchResponse(BaseModel):
    results: list[BatchItem]


class BodyLimit:
    """ASGI middleware: 413 for bodies over the limit, whether or not Content-Length is sent.

    The body is read (up to the limit) before the app sees it, then replayed.
    """

    def __init__(self, app, max_bytes: int) -> None:
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        too_big = JSONResponse({"detail": "request body too large"}, status_code=413)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            return await too_big(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return None  # client went away
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                return await too_big(scope, receive, send)
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)


def _make_triage(provider: str):
    kb = knowledge.load()
    ctx = offline.Context.default()
    if provider == "offline":

        def run_offline(alert):
            started = time.perf_counter()
            result = offline.triage(alert, kb, ctx)
            return Outcome(result=result, latency_ms=(time.perf_counter() - started) * 1000)

        return run_offline
    complete = llm.anthropic_completion() if provider == "anthropic" else llm.openai_compatible_completion()
    return partial(llm.triage_with_metrics, kb=kb, complete=complete, provider=provider, ctx=ctx)


def create_app(settings: Settings | None = None, triage_fn=None) -> FastAPI:
    settings = settings or Settings.from_env()
    triage_fn = triage_fn or _make_triage(settings.provider)
    log.configure()
    app = FastAPI(title="alert-triage-llm", version="1.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, max_bytes=settings.max_body_bytes)

    def require_key(request: Request) -> None:
        supplied = request.headers.get("x-api-key") or ""
        auth = request.headers.get("authorization") or ""
        if not supplied and auth.lower().startswith("bearer "):
            supplied = auth[7:]
        # compare against every key so the time taken does not depend on which key matched
        matched = False
        for key in settings.api_keys:
            matched |= hmac.compare_digest(supplied.encode(), key.encode())
        if not matched:
            log.LOGGER.warning("request rejected", extra={"reason": "bad or missing API key", "path": request.url.path})
            raise HTTPException(status_code=401, detail="invalid or missing API key", headers={"WWW-Authenticate": "Bearer"})

    def one(raw: dict) -> TriageResponse:
        alert = normalize(raw)
        outcome = triage_fn(alert)
        log.log_outcome(alert, outcome)
        return TriageResponse(
            result=outcome.result,
            latency_ms=round(outcome.latency_ms, 1),
            input_tokens=outcome.input_tokens,
            output_tokens=outcome.output_tokens,
            cost_usd=outcome.cost_usd,
        )

    def gated(fn):
        if not settings._gate.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="busy, retry later", headers={"Retry-After": "1"})
        try:
            return fn()
        finally:
            settings._gate.release()

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "provider": settings.provider}

    @app.post("/triage", response_model=TriageResponse, dependencies=[Depends(require_key)])
    def triage_one(alert: dict[str, Any]) -> TriageResponse:
        try:
            return gated(lambda: one(alert))
        except ValueError as exc:  # unrecognised alert format
            raise HTTPException(status_code=422, detail=str(exc)) from None

    @app.post("/triage/batch", response_model=BatchResponse, dependencies=[Depends(require_key)])
    def triage_batch(body: BatchRequest) -> BatchResponse:
        if len(body.alerts) > settings.max_batch:
            raise HTTPException(status_code=413, detail=f"at most {settings.max_batch} alerts per batch")

        def run() -> BatchResponse:
            items = []
            for n, raw in enumerate(body.alerts):
                try:
                    items.append(BatchItem(index=n, response=one(raw)))
                except ValueError as exc:
                    items.append(BatchItem(index=n, error=str(exc)))
            return BatchResponse(results=items)

        return gated(run)

    return app


def serve(host: str, port: int) -> None:  # pragma: no cover - thin wrapper around uvicorn
    import uvicorn

    uvicorn.run(create_app(), host=host, port=port, log_level="warning", access_log=False, server_header=False)
