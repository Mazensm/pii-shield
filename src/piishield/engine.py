"""Scanning and redaction."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from piishield.detectors import DETECTORS, Finding, Kind, find_phones
from piishield.validators import digits_only

_PRIORITY = {d.kind: d.priority for d in DETECTORS} | {Kind.PHONE: 55}


class Mode(StrEnum):
    LABEL = "label"  # [EMAIL]
    MASK = "mask"  # ********
    PARTIAL = "partial"  # **** **** **** 4242, j***@example.com
    HASH = "hash"  # [EMAIL:3f9a2c1b] - same input, same output, irreversible (needs a key)
    PSEUDONYMIZE = "pseudonymize"  # <EMAIL_1> - reversible with the vault


def scan(
    text: str,
    *,
    kinds: Iterable[Kind] | None = None,
    phone_region: str = "US",
    min_confidence: float = 0.0,
) -> list[Finding]:
    """Find sensitive values. Overlapping matches are resolved so each character belongs to at
    most one finding: higher priority wins, then the longer match."""
    wanted = set(kinds) if kinds is not None else set(Kind)
    candidates: list[Finding] = []
    for detector in DETECTORS:
        if detector.kind in wanted:
            candidates.extend(detector.find(text))
    if Kind.PHONE in wanted:
        candidates.extend(find_phones(text, phone_region))

    candidates = [c for c in candidates if c.confidence >= min_confidence]
    candidates.sort(key=lambda f: (-_PRIORITY[f.kind], -(f.end - f.start), f.start))
    chosen: list[Finding] = []
    for c in candidates:
        if not any(c.overlaps(x) for x in chosen):
            chosen.append(c)
    return sorted(chosen, key=lambda f: f.start)


@dataclass
class Vault:
    """Remembers pseudonym <-> original so redacted text can be restored later.

    The same value always gets the same token within a vault, so an LLM still sees that two
    mentions refer to the same email or card, without ever seeing the value itself.
    """

    forward: dict[str, str] = field(default_factory=dict)  # original -> token
    reverse: dict[str, str] = field(default_factory=dict)  # token -> original
    _counters: dict[str, int] = field(default_factory=dict)

    def token_for(self, kind: Kind, value: str) -> str:
        key = f"{kind}\x00{value}"
        if key not in self.forward:
            n = self._counters.get(kind, 0) + 1
            self._counters[kind] = n
            token = f"<{kind}_{n}>"
            self.forward[key] = token
            self.reverse[token] = value
        return self.forward[key]

    def restore(self, text: str) -> str:
        # Longest tokens first so <EMAIL_12> isn't clobbered by <EMAIL_1>.
        for token in sorted(self.reverse, key=len, reverse=True):
            text = text.replace(token, self.reverse[token])
        return text

    def to_dict(self) -> dict[str, str]:
        return dict(self.reverse)

    @classmethod
    def from_dict(cls, mapping: dict[str, str]) -> Vault:
        vault = cls()
        for token, value in mapping.items():
            kind = token.strip("<>").rsplit("_", 1)[0]
            vault.reverse[token] = value
            vault.forward[f"{kind}\x00{value}"] = token
            number = int(token.strip("<>").rsplit("_", 1)[1])
            vault._counters[kind] = max(vault._counters.get(kind, 0), number)
        return vault


@dataclass
class RedactionResult:
    text: str
    findings: list[Finding]
    vault: Vault | None = None

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.kind] = out.get(f.kind, 0) + 1
        return out


def redact(
    text: str,
    *,
    mode: Mode | str = Mode.LABEL,
    kinds: Iterable[Kind] | None = None,
    phone_region: str = "US",
    min_confidence: float = 0.0,
    vault: Vault | None = None,
    hash_key: bytes | None = None,
) -> RedactionResult:
    mode = Mode(mode)
    if mode is Mode.HASH and not hash_key:
        # Unkeyed hashes of low-entropy data (SSNs, phone numbers) can be brute forced.
        raise ValueError("hash mode needs a secret hash_key")
    if mode is Mode.PSEUDONYMIZE and vault is None:
        vault = Vault()

    findings = scan(text, kinds=kinds, phone_region=phone_region, min_confidence=min_confidence)
    parts: list[str] = []
    cursor = 0
    for f in findings:
        parts.append(text[cursor : f.start])
        parts.append(_replacement(f, mode, vault, hash_key))
        cursor = f.end
    parts.append(text[cursor:])
    return RedactionResult("".join(parts), findings, vault)


def _replacement(f: Finding, mode: Mode, vault: Vault | None, hash_key: bytes | None) -> str:
    if mode is Mode.LABEL:
        return f"[{f.kind}]"
    if mode is Mode.MASK:
        return "*" * len(f.text)
    if mode is Mode.HASH:
        assert hash_key is not None
        digest = hmac.new(hash_key, f"{f.kind}:{f.text}".encode(), hashlib.sha256).hexdigest()[:10]
        return f"[{f.kind}:{digest}]"
    if mode is Mode.PSEUDONYMIZE:
        assert vault is not None
        return vault.token_for(f.kind, f.text)
    return _partial(f)


def _partial(f: Finding) -> str:
    """Keep just enough to be useful to a human (last 4 digits, email domain), mask the rest."""
    if f.kind is Kind.CREDIT_CARD:
        last4 = digits_only(f.text)[-4:]
        return "".join("*" if ch.isdigit() else ch for ch in f.text[:-4]) + last4
    if f.kind is Kind.US_SSN:
        return "***-**-" + digits_only(f.text)[-4:]
    if f.kind is Kind.EMAIL:
        local, _, domain = f.text.partition("@")
        return f"{local[:1]}{'*' * max(len(local) - 1, 2)}@{domain}"
    if f.kind is Kind.PHONE:
        digits_seen = 0
        total = len(digits_only(f.text))
        out = []
        for ch in f.text:
            if ch.isdigit():
                digits_seen += 1
                out.append(ch if digits_seen > total - 2 else "*")
            else:
                out.append(ch)
        return "".join(out)
    if f.kind is Kind.IBAN:
        compact = f.text.replace(" ", "")
        return compact[:4] + "*" * (len(compact) - 8) + compact[-4:]
    # Secrets get no partial reveal.
    return f"[{f.kind}]"
