"""Redaction for JSON-like data: values are redacted, keys and structure are preserved."""

from __future__ import annotations

from typing import Any

from piishield.detectors import Finding
from piishield.engine import Mode, Vault, redact


def redact_json(
    data: Any,
    *,
    mode: Mode | str = Mode.LABEL,
    vault: Vault | None = None,
    hash_key: bytes | None = None,
    phone_region: str = "US",
    findings: list[tuple[str, Finding]] | None = None,
) -> Any:
    """Recursively redacts every string value. Each finding is recorded with its JSON path
    (e.g. ``$.customers[2].email``) so you can see exactly where sensitive data lived."""
    mode = Mode(mode)
    if mode is Mode.PSEUDONYMIZE and vault is None:
        vault = Vault()
    found = findings if findings is not None else []

    def walk(node: Any, path: str) -> Any:
        if isinstance(node, dict):
            return {k: walk(v, f"{path}.{k}") for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(node)]
        if isinstance(node, str):
            result = redact(node, mode=mode, vault=vault, hash_key=hash_key, phone_region=phone_region)
            found.extend((path, f) for f in result.findings)
            return result.text
        return node

    return walk(data, "$")
