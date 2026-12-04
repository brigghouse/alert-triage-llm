# syntax=docker/dockerfile:1
# Triage service image: non-root, no build tools in the final stage, base pinned by digest.
#   docker build -t alert-triage-llm .
#   docker run --rm -p 8080:8080 -e TRIAGE_API_KEY=$(openssl rand -hex 32) --read-only alert-triage-llm

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
RUN python -m venv /opt/venv
COPY requirements.txt .
RUN /opt/venv/bin/pip install -r requirements.txt

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
LABEL org.opencontainers.image.source="https://github.com/brigghouse/alert-triage-llm" \
      org.opencontainers.image.licenses="MIT"
RUN groupadd --system --gid 10001 triage && useradd --system --uid 10001 --gid triage --no-create-home --shell /usr/sbin/nologin triage
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY triage ./triage
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TRIAGE_PROVIDER=offline
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]
ENTRYPOINT ["python", "-m", "triage", "serve", "--host", "0.0.0.0", "--port", "8080"]
