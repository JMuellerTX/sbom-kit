"""Release/QA portal webhook stub for the SBOM kit testbed (synthetic data only).

Records release events and consumed-component notifications in a local JSONL journal so a pipeline
can prove that it reported the signed SBOM, gate report and build metadata. Endpoint shapes follow
the research note (cases/OpenSource_Enterprise_CI_Testbed.md, sections 4.4 and 6.3) in simplified form.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException

app = FastAPI(title="SBOM kit testbed release portal stub", version="1.0.0")
DATA_FILE = Path("/app/data/radar_events.jsonl")


def _journal(kind: str, payload: dict[str, Any]) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    entry = {"received_at": datetime.now(timezone.utc).isoformat(), "kind": kind, "payload": payload}
    with DATA_FILE.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/releases")
def record_release(payload: dict[str, Any]) -> dict[str, Any]:
    if not payload.get("product") or not payload.get("version"):
        raise HTTPException(status_code=400, detail="product and version are required")
    _journal("release", payload)
    return {"accepted": True, "product": payload.get("product"), "version": payload.get("version")}


@app.post("/api/v1/consumed-components")
def record_consumed_components(payload: dict[str, Any]) -> dict[str, Any]:
    _journal("consumed_components", payload)
    return {"accepted": True, "sbom_url": payload.get("sbom_url")}


@app.get("/api/v1/events")
def list_events() -> list[dict[str, Any]]:
    if not DATA_FILE.is_file():
        return []
    return [json.loads(line) for line in DATA_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
