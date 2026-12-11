"""The catalogue of things pii-shield can find.

Each detector is a regex that proposes candidates plus an optional validator that confirms them.
Priorities resolve overlaps: if a span matches several detectors, the most specific wins
(an AWS key inside a URL is reported as an AWS key, not a URL).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum

import phonenumbers

from piishield import validators as v


class Kind(StrEnum):
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    CREDIT_CARD = "CREDIT_CARD"
    US_SSN = "US_SSN"
    IBAN = "IBAN"
    IP_ADDRESS = "IP_ADDRESS"
    URL_CREDENTIALS = "URL_CREDENTIALS"
    AWS_ACCESS_KEY = "AWS_ACCESS_KEY"
    GITHUB_TOKEN = "GITHUB_TOKEN"
    SLACK_TOKEN = "SLACK_TOKEN"
    STRIPE_KEY = "STRIPE_KEY"
    GOOGLE_API_KEY = "GOOGLE_API_KEY"
    OPENAI_KEY = "OPENAI_KEY"
    PRIVATE_KEY = "PRIVATE_KEY"
    JWT = "JWT"
    GENERIC_SECRET = "GENERIC_SECRET"

    @property
    def is_secret(self) -> bool:
        return self in SECRET_KINDS


SECRET_KINDS = {
    Kind.URL_CREDENTIALS,
    Kind.AWS_ACCESS_KEY,
    Kind.GITHUB_TOKEN,
    Kind.SLACK_TOKEN,
    Kind.STRIPE_KEY,
    Kind.GOOGLE_API_KEY,
    Kind.OPENAI_KEY,
    Kind.PRIVATE_KEY,
    Kind.JWT,
    Kind.GENERIC_SECRET,
}


@dataclass(frozen=True, slots=True)
class Finding:
    kind: Kind
    start: int
    end: int
    text: str
    confidence: float
    detail: str | None = None

    def overlaps(self, other: Finding) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass(frozen=True)
class Detector:
    kind: Kind
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    confidence: float = 0.9
    priority: int = 50
    # Which regex group holds the sensitive value (0 = whole match).
    group: int = 0
    describe: Callable[[str], str | None] = field(default=lambda _s: None)

    def find(self, text: str) -> Iterator[Finding]:
        for m in self.pattern.finditer(text):
            value = m.group(self.group)
            if not value or (self.validator and not self.validator(value)):
                continue
            start, end = m.span(self.group)
            yield Finding(self.kind, start, end, value, self.confidence, self.describe(value))


B = r"(?<![\w@.])"  # left boundary: not glued to a word, email or domain
E = r"(?![\w@])"  # right boundary


def _generic_secret_valid(value: str) -> bool:
    return len(value) >= 16 and v.shannon_entropy(value) >= 3.5


DETECTORS: list[Detector] = [
    Detector(
        Kind.PRIVATE_KEY,
        re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z ]+ )?PRIVATE KEY-----"),
        confidence=0.99,
        priority=100,
    ),
    Detector(
        Kind.AWS_ACCESS_KEY,
        re.compile(B + r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}" + E),
        confidence=0.98,
        priority=95,
    ),
    Detector(
        Kind.GITHUB_TOKEN,
        re.compile(B + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})" + E),
        confidence=0.99,
        priority=95,
    ),
    Detector(
        Kind.SLACK_TOKEN,
        re.compile(B + r"xox[abprs]-[A-Za-z0-9-]{10,}" + E),
        confidence=0.97,
        priority=95,
    ),
    Detector(
        Kind.STRIPE_KEY,
        re.compile(B + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}" + E),
        confidence=0.98,
        priority=95,
    ),
    Detector(
        Kind.GOOGLE_API_KEY,
        re.compile(B + r"AIza[0-9A-Za-z_\-]{35}" + E),
        confidence=0.97,
        priority=95,
    ),
    Detector(
        Kind.OPENAI_KEY,
        re.compile(B + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}" + E),
        confidence=0.9,
        priority=90,
    ),
    Detector(
        Kind.JWT,
        re.compile(B + r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+" + E),
        validator=v.jwt_valid,
        confidence=0.97,
        priority=90,
    ),
    Detector(
        Kind.URL_CREDENTIALS,
        re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@[^\s/]+", re.I),
        group=1,  # only the password is sensitive
        confidence=0.95,
        priority=85,
    ),
    Detector(
        Kind.GENERIC_SECRET,
        # password = "...", api_key: '...', token=...
        re.compile(
            r"(?i)\b(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token|client[_-]?secret)"
            r"\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
        ),
        group=1,
        validator=_generic_secret_valid,
        confidence=0.75,
        priority=40,
    ),
    Detector(
        Kind.EMAIL,
        re.compile(B + r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}" + E),
        confidence=0.97,
        priority=70,
    ),
    Detector(
        Kind.CREDIT_CARD,
        re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        validator=lambda s: v.luhn_valid(s) and v.card_brand(s) is not None,
        confidence=0.95,
        priority=80,
        describe=v.card_brand,
    ),
    Detector(
        Kind.US_SSN,
        re.compile(r"(?<!\d)\d{3}[- ]\d{2}[- ]\d{4}(?!\d)"),
        validator=v.ssn_valid,
        confidence=0.85,
        priority=75,
    ),
    Detector(
        Kind.IBAN,
        re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
        validator=v.iban_valid,
        confidence=0.97,
        priority=80,
    ),
    Detector(
        Kind.IP_ADDRESS,
        re.compile(
            r"(?<![\w.:])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w:]|\.\d)"
            r"|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])"
        ),
        validator=v.ip_valid,
        confidence=0.9,
        priority=60,
    ),
]


_DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def find_phones(text: str, region: str) -> Iterator[Finding]:
    """Phone numbers use Google's libphonenumber, which knows every country's numbering plan,
    instead of a regex that would match any run of digits."""
    for match in phonenumbers.PhoneNumberMatcher(text, region, leniency=phonenumbers.Leniency.VALID):
        # libphonenumber will happily read a dotted IPv4 address as a phone number.
        if _DOTTED_QUAD.fullmatch(match.raw_string):
            continue
        region_code = phonenumbers.region_code_for_number(match.number)
        yield Finding(Kind.PHONE, match.start, match.end, match.raw_string, 0.9, region_code)
