# pii-shield

[![CI](https://github.com/Mazensm/pii-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/Mazensm/pii-shield/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab)
![Typed](https://img.shields.io/badge/mypy-strict-2a6db2)
![License](https://img.shields.io/badge/license-MIT-green)

**Find and redact personal data and secrets before text reaches an LLM, a log file, or a dataset.**

People paste customer emails, support tickets and stack traces into ChatGPT every day. Logs quietly collect card numbers and API keys. pii-shield is a small, fast, dependency-light Python library and CLI that catches that data first, with **reversible pseudonymization** so you can still use an LLM on sensitive text and get real names back in the answer.

```python
from piishield import redact

prompt = redact(
    "Write a refund email to sara.ahmed@example.com for card 4242 4242 4242 4242",
    mode="pseudonymize",
)
prompt.text
# 'Write a refund email to <EMAIL_1> for card <CREDIT_CARD_1>'   <- safe to send to any LLM

answer = call_your_llm(prompt.text)       # "To: <EMAIL_1> ... refunded to card <CREDIT_CARD_1>"
prompt.vault.restore(answer)              # real values put back, locally
```

## What it detects

| Personal data | How it's confirmed |
| --- | --- |
| Email addresses | strict boundaries (not `@handles`, not `user@localhost`) |
| Phone numbers | Google's libphonenumber, using each country's real numbering plan |
| Credit cards | **Luhn checksum** + issuer prefix (Visa, Mastercard, Amex, Discover) |
| US Social Security numbers | SSA structural rules (no 000/666/9xx areas, no 00 group, no 0000 serial) |
| IBANs | **ISO 13616 mod-97 checksum** |
| IPv4 / IPv6 addresses | parsed by `ipaddress`; loopback ignored; versions like `1.2.3.4.5` rejected |

| Secrets | |
| --- | --- |
| AWS access keys, GitHub tokens, Slack tokens, Stripe keys, Google API keys, OpenAI keys | provider-specific formats |
| Private keys | PEM `BEGIN ... PRIVATE KEY` blocks |
| JWTs | header must decode to JSON with an `alg` |
| Passwords in connection strings | only the password in `postgres://user:PASSWORD@host` is redacted |
| Generic secrets | `password=` / `api_key:` / `token=` followed by a value with high **Shannon entropy** (so `password=changeme` in docs isn't flagged, but a real random secret is) |

Regexes only propose candidates. **Validators decide.** That's what keeps false positives low: a random 16 digit order number almost never passes a Luhn check, so it isn't flagged as a card.

When matches overlap, the most specific detector wins: an AWS key after `token=` is reported once, as an AWS key.

## Redaction modes

| Mode | `sara@example.com`, `4242 4242 4242 4242` | Use it for |
| --- | --- | --- |
| `label` (default) | `[EMAIL]`, `[CREDIT_CARD]` | logs, sharing |
| `mask` | `****************`, `*******************` | fixed-width layouts |
| `partial` | `s***@example.com`, `**** **** **** 4242` | support tools where humans need a hint |
| `pseudonymize` | `<EMAIL_1>`, `<CREDIT_CARD_1>` | **LLM prompts**; reversible with the vault |
| `hash` | `[EMAIL:3f9a2c1b0e]` | analytics joins across datasets; keyed HMAC, irreversible |

* Pseudonyms are consistent: the same email gets the same token everywhere in a vault, so an LLM can still tell that two mentions are the same person.
* Hash mode **requires a secret key**. Unkeyed hashes of SSNs or phone numbers can be brute forced in minutes.
* Secrets never get a partial reveal, in any mode.

## CLI

```bash
pip install pii-shield

piishield scan app.log                       # file:line:col: KIND, exit 1 if anything found
piishield scan --json src/ config/*.env      # machine-readable report
piishield redact notes.txt -m partial        # print redacted text
piishield redact customers.json              # JSON-aware: keys and structure preserved

# LLM workflow from the shell
cat ticket.txt | piishield redact -m pseudonymize --vault vault.json > safe_prompt.txt
cat llm_reply.txt | piishield restore --vault vault.json
```

Scan reports never print the secret they found (they'd end up in CI logs). Vault files are written with `0600` permissions because they hold the real values.

### As a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Mazensm/pii-shield
    rev: v1.0.0
    hooks:
      - id: piishield
```

## HTTP API

```bash
pip install "pii-shield[api]"
uvicorn piishield.api:app
```

`POST /scan`, `POST /redact`, `POST /restore`. The server is **stateless**: the pseudonym vault is returned to the caller and sent back on restore, so nothing sensitive is stored server side. Handy as a sidecar in front of an internal LLM gateway.

## Accuracy

`python examples/benchmark.py` generates 2,000 seeded documents that mix real-looking values with look-alikes that must *not* be flagged (order numbers, build versions, timestamps, room numbers, ticket IDs):

| Kind | Precision | Recall |
| --- | --- | --- |
| EMAIL | 100.0% | 100.0% |
| CREDIT_CARD | 100.0% | 100.0% |
| US_SSN | 100.0% | 100.0% |
| PHONE | 100.0% | 100.0% |
| IP_ADDRESS | 100.0% | 100.0% |

Throughput is about 0.5M characters per second on one core. This is a synthetic benchmark, so treat it as a regression guard rather than a real-world accuracy claim. It already earned its keep: it caught libphonenumber reading dotted IP addresses as phone numbers, which is now fixed and tested.

## Testing

41 tests, including property-based tests with Hypothesis (*every* Luhn-valid Visa number is found; random lowercase prose *never* triggers a finding), CLI and API round trips, and a check that scan output never leaks secrets. CI runs ruff, `mypy --strict`, the tests and the benchmark on Python 3.11 to 3.13, then builds and smoke-tests the wheel.

Test secrets are assembled at runtime from fragments, so this repository never contains a literal token that a secret scanner would flag.

## Limitations

Being honest about scope: pii-shield finds **structured** identifiers. It does not detect names, street addresses or free-text medical details, which need an NER model (spaCy or Presidio). It's designed to be the fast, deterministic first layer, and plugging an NER detector in is on the roadmap.

## Roadmap

* Optional NER detector for names and addresses (spaCy)
* More national IDs (UK NINO, Canadian SIN, Indian Aadhaar with Verhoeff checksum)
* Streaming mode for multi-GB logs

## License

MIT
