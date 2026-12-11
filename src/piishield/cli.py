"""Command line interface.

piishield scan app.log                   # report findings, exit 1 if any (CI / pre-commit)
piishield redact notes.txt -m partial    # print redacted text
cat prompt.txt | piishield redact -m pseudonymize --vault vault.json > safe.txt
cat llm_answer.txt | piishield restore --vault vault.json
piishield redact customers.json          # JSON-aware: keys and structure preserved
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from piishield import __version__
from piishield.detectors import Kind
from piishield.engine import Mode, Vault, redact, scan
from piishield.structured import redact_json


def _read(path: str | None) -> str:
    if path in (None, "-"):
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _kinds(value: str | None) -> list[Kind] | None:
    if not value:
        return None
    try:
        return [Kind(k.strip().upper()) for k in value.split(",")]
    except ValueError as exc:
        raise SystemExit(f"Unknown kind in --only. Choose from: {', '.join(Kind)}") from exc


def _load_vault(path: str | None) -> Vault | None:
    if path and Path(path).exists():
        return Vault.from_dict(json.loads(Path(path).read_text()))
    return Vault() if path else None


def cmd_scan(args: argparse.Namespace) -> int:
    files = args.files or ["-"]
    total = 0
    report = []
    for name in files:
        text = _read(name)
        for f in scan(text, kinds=_kinds(args.only), phone_region=args.region, min_confidence=args.min_confidence):
            total += 1
            line = text.count("\n", 0, f.start) + 1
            column = f.start - (text.rfind("\n", 0, f.start) + 1) + 1
            # Never print the secret itself: the scan report might end up in CI logs.
            preview = f.text[:2] + "…" if f.kind.is_secret else f.text
            report.append(
                {
                    "file": name,
                    "line": line,
                    "column": column,
                    "kind": f.kind.value,
                    "confidence": f.confidence,
                    "preview": preview,
                }
            )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report:
            print(f"{r['file']}:{r['line']}:{r['column']}: {r['kind']} ({r['preview']})")
        print(f"\n{total} finding(s)" if total else "No sensitive data found.", file=sys.stderr)
    return 1 if total and not args.no_fail else 0


def cmd_redact(args: argparse.Namespace) -> int:
    text = _read(args.file)
    vault = _load_vault(args.vault)
    hash_key = os.environ.get("PIISHIELD_HASH_KEY", "").encode() or None
    mode = Mode(args.mode)
    if mode is Mode.PSEUDONYMIZE and vault is None:
        vault = Vault()

    is_json = args.json_input or (args.file or "").endswith(".json")
    if is_json:
        output = json.dumps(
            redact_json(json.loads(text), mode=mode, vault=vault, hash_key=hash_key, phone_region=args.region),
            indent=2,
            ensure_ascii=False,
        )
    else:
        output = redact(
            text, mode=mode, kinds=_kinds(args.only), phone_region=args.region, vault=vault, hash_key=hash_key
        ).text
    sys.stdout.write(output if output.endswith("\n") else output + "\n")

    if args.vault and vault is not None:
        Path(args.vault).write_text(json.dumps(vault.to_dict(), indent=2))
        Path(args.vault).chmod(0o600)  # the vault holds the real values
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    vault = _load_vault(args.vault)
    if vault is None or not Path(args.vault).exists():
        raise SystemExit(f"Vault file not found: {args.vault}")
    sys.stdout.write(vault.restore(_read(args.file)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="piishield", description="Find and redact personal data and secrets.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--region", default="US", help="default country for phone numbers (ISO code)")
    common.add_argument("--only", help="comma separated kinds, e.g. EMAIL,CREDIT_CARD")

    s = sub.add_parser("scan", parents=[common], help="report findings")
    s.add_argument("files", nargs="*")
    s.add_argument("--json", action="store_true")
    s.add_argument("--min-confidence", type=float, default=0.0)
    s.add_argument("--no-fail", action="store_true", help="exit 0 even when something is found")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("redact", parents=[common], help="print redacted text")
    r.add_argument("file", nargs="?")
    r.add_argument("-m", "--mode", choices=[m.value for m in Mode], default=Mode.LABEL.value)
    r.add_argument("--vault", help="pseudonym vault file (created or extended)")
    r.add_argument("--json-input", action="store_true", help="treat input as JSON")
    r.set_defaults(func=cmd_redact)

    t = sub.add_parser("restore", help="put original values back using a vault")
    t.add_argument("file", nargs="?")
    t.add_argument("--vault", required=True)
    t.set_defaults(func=cmd_restore)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
