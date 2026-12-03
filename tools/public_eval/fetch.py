"""Download the dataset files listed in sources.json, pinned to a commit, and check their SHA-256.

Only the individual files needed are fetched (no clone of either repository). Files go to
.cache/public-datasets/, which is git-ignored: the datasets are not redistributed in this repository,
only the alerts derived from them in data/eval_public.jsonl (see data/PROVENANCE.md).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent.parent / ".cache" / "public-datasets"
ALLOWED_PREFIXES = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/",
    "https://media.githubusercontent.com/media/splunk/attack_data/",
)


def fetch(source: dict) -> Path:
    if not source["url"].startswith(ALLOWED_PREFIXES):
        raise SystemExit(f"{source['id']}: URL outside the two pinned repositories")
    dest = CACHE / source["id"].replace("/", "__")
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == source["sha256"]:
        return dest
    resp = httpx.get(source["url"], follow_redirects=True, timeout=120)
    resp.raise_for_status()
    digest = hashlib.sha256(resp.content).hexdigest()
    if digest != source["sha256"]:
        raise SystemExit(f"{source['id']}: SHA-256 {digest} does not match the pinned {source['sha256']}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(resp.content)
    return dest


def main() -> int:
    sources = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))
    for source in sources:
        path = fetch(source)
        print(f"ok  {source['id']}  ({path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
