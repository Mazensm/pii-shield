"""Checksum and structure validators.

Regexes find candidates; these functions decide whether a candidate is real. This is what keeps
false positives low: a random 16 digit order number almost never passes the Luhn check, and a
random 9 digit number often isn't a structurally valid SSN.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
from collections import Counter


def digits_only(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def luhn_valid(number: str) -> bool:
    """Payment card checksum (ISO/IEC 7812)."""
    digits = digits_only(number)
    if not 12 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(number: str) -> str | None:
    d = digits_only(number)
    if d.startswith("4"):
        return "visa"
    if d[:2] in {"51", "52", "53", "54", "55"} or 2221 <= int(d[:4] or 0) <= 2720:
        return "mastercard"
    if d[:2] in {"34", "37"}:
        return "amex"
    if d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3] or 0) <= 649:
        return "discover"
    return None


def ssn_valid(value: str) -> bool:
    """US Social Security Number structural rules (SSA): area not 000, 666 or 900-999;
    group not 00; serial not 0000."""
    d = digits_only(value)
    if len(d) != 9:
        return False
    area, group, serial = int(d[:3]), int(d[3:5]), int(d[5:])
    return area not in (0, 666) and area < 900 and group != 0 and serial != 0


def iban_valid(value: str) -> bool:
    """ISO 13616 mod-97 check."""
    s = value.replace(" ", "").upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def ip_valid(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    # Loopback and unspecified addresses aren't personal data.
    return not (ip.is_loopback or ip.is_unspecified)


def jwt_valid(value: str) -> bool:
    """A JWT is three base64url segments whose header decodes to JSON with an 'alg'."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    try:
        padded = parts[0] + "=" * (-len(parts[0]) % 4)
        header = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, json.JSONDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header


def shannon_entropy(value: str) -> float:
    """Bits per character. Random API keys score ~4.5+, English words ~2.5-3.5."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
