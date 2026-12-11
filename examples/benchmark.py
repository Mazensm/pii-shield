"""Measures precision and recall on a synthetic labeled corpus.

    python examples/benchmark.py

Each document mixes realistic filler text with known sensitive values (and look-alikes that
should NOT be flagged, like order numbers, versions and timestamps). Seeded, so results are
reproducible.
"""

from __future__ import annotations

import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from piishield import Kind, scan
from piishield.validators import luhn_valid

rng = random.Random(7)
FIRST = ["sara", "omar", "liam", "amina", "noah", "fatima", "lucas", "yusuf", "mia", "kofi"]
DOMAINS = ["example.com", "mail.example.org", "acme.io", "uni.example.edu"]
FILLER = [
    "Please review the attached report before Friday.",
    "Revenue grew 12% quarter over quarter to $4.2M.",
    "Build 3.11.4 was deployed at 09:30 on 2026-03-01.",
    "Room 404 on floor 12 is booked for the retro.",
    "Ticket ABC-1234 was closed as a duplicate.",
    "Order 1234567812345678 shipped via ground.",
    "The meeting moved to 14:45 in building 7.",
]


def card() -> str:
    while True:
        body = "4" + "".join(rng.choice("0123456789") for _ in range(14))
        for c in "0123456789":
            if luhn_valid(body + c):
                n = body + c
                return " ".join(n[i : i + 4] for i in range(0, 16, 4))


def ssn() -> str:
    return f"{rng.randint(1, 665):03d}-{rng.randint(1, 99):02d}-{rng.randint(1, 9999):04d}"


def phone() -> str:
    return f"(804) {rng.randint(200, 999)}-{rng.randint(1000, 9999)}"


def ip() -> str:
    # 127.x is loopback, which pii-shield deliberately ignores (it identifies no one).
    first = rng.choice([rng.randint(11, 126), rng.randint(128, 198)])
    return f"{first}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def email() -> str:
    return f"{rng.choice(FIRST)}.{rng.randint(1, 999)}@{rng.choice(DOMAINS)}"


GENERATORS = {Kind.EMAIL: email, Kind.CREDIT_CARD: card, Kind.US_SSN: ssn, Kind.PHONE: phone, Kind.IP_ADDRESS: ip}
TEMPLATES = {
    Kind.EMAIL: "Contact {} for access.",
    Kind.CREDIT_CARD: "Charged card {} for the renewal.",
    Kind.US_SSN: "Applicant SSN: {}.",
    Kind.PHONE: "Call me at {} after 5pm.",
    Kind.IP_ADDRESS: "Login attempt from {} was blocked.",
}


def main(docs: int = 2000) -> None:
    tp: Counter[Kind] = Counter()
    fp: Counter[Kind] = Counter()
    fn: Counter[Kind] = Counter()
    total_chars = 0
    start = time.perf_counter()
    for _ in range(docs):
        sentences = rng.sample(FILLER, 3)
        expected: list[tuple[Kind, str]] = []
        for kind in rng.sample(list(GENERATORS), 2):
            value = GENERATORS[kind]()
            expected.append((kind, value))
            sentences.insert(rng.randrange(len(sentences) + 1), TEMPLATES[kind].format(value))
        text = " ".join(sentences)
        total_chars += len(text)
        got = [(f.kind, f.text) for f in scan(text)]
        for item in got:
            (tp if item in expected else fp)[item[0]] += 1
        for item in expected:
            if item not in got:
                fn[item[0]] += 1
    elapsed = time.perf_counter() - start

    print(f"{docs} documents, {total_chars / 1e6:.2f}M chars, {total_chars / elapsed / 1e6:.2f}M chars/sec\n")
    print("| Kind | Precision | Recall |\n| --- | --- | --- |")
    for kind in GENERATORS:
        p = tp[kind] / max(tp[kind] + fp[kind], 1)
        r = tp[kind] / max(tp[kind] + fn[kind], 1)
        print(f"| {kind} | {p:.1%} | {r:.1%} |")
    others = {k: v for k, v in fp.items() if k not in GENERATORS}
    print(f"\nFalse positives of other kinds: {others or 'none'}")


if __name__ == "__main__":
    main()
