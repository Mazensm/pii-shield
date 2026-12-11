"""Optional HTTP API: `pip install "pii-shield[api]"` then `uvicorn piishield.api:app`.

Useful as a sidecar in front of an LLM gateway: redact the prompt, call the model, restore the
answer. The vault travels with the client, so the server keeps no state and stores no data.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from piishield import __version__
from piishield.detectors import Kind
from piishield.engine import Mode, Vault, redact, scan

app = FastAPI(
    title="pii-shield",
    version=__version__,
    description="Find and redact personal data and secrets. Stateless: nothing is stored.",
)


class ScanRequest(BaseModel):
    text: str = Field(max_length=1_000_000)
    kinds: list[Kind] | None = None
    phone_region: str = "US"


class RedactRequest(ScanRequest):
    mode: Mode = Mode.PSEUDONYMIZE
    vault: dict[str, str] | None = Field(default=None, description="Pass back to keep tokens consistent")


class RestoreRequest(BaseModel):
    text: str = Field(max_length=1_000_000)
    vault: dict[str, str]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan")
def scan_endpoint(body: ScanRequest) -> dict[str, Any]:
    findings = scan(body.text, kinds=body.kinds, phone_region=body.phone_region)
    return {
        "findings": [
            {"kind": f.kind, "start": f.start, "end": f.end, "confidence": f.confidence, "detail": f.detail}
            for f in findings
        ]
    }


@app.post("/redact")
def redact_endpoint(body: RedactRequest) -> dict[str, Any]:
    if body.mode is Mode.HASH:
        return {"error": "hash mode is not available over the API; use the library with your own key"}
    vault = Vault.from_dict(body.vault) if body.vault else Vault()
    result = redact(body.text, mode=body.mode, kinds=body.kinds, phone_region=body.phone_region, vault=vault)
    return {
        "text": result.text,
        "counts": result.counts,
        "vault": vault.to_dict() if body.mode is Mode.PSEUDONYMIZE else None,
    }


@app.post("/restore")
def restore_endpoint(body: RestoreRequest) -> dict[str, str]:
    return {"text": Vault.from_dict(body.vault).restore(body.text)}
