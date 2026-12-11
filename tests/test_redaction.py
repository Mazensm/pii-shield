import json

import pytest
from fastapi.testclient import TestClient

from piishield import Kind, Mode, Vault, redact, redact_json
from piishield.api import app
from piishield.cli import main
from tests import fixtures as fx

TEXT = (
    "Customer Sara (sara.ahmed@example.com) paid with 4242 4242 4242 4242. "
    "She emailed again from sara.ahmed@example.com. Support: help@acme.io. SSN 123-45-6789."
)


def test_label_mode():
    out = redact(TEXT).text
    assert "sara.ahmed@example.com" not in out
    assert out.count("[EMAIL]") == 3
    assert "[CREDIT_CARD]" in out and "[US_SSN]" in out


def test_mask_preserves_length():
    out = redact("card 4242 4242 4242 4242!", mode=Mode.MASK).text
    assert out == "card " + "*" * 19 + "!"


def test_partial_mode_keeps_what_a_human_needs():
    out = redact(TEXT, mode="partial").text
    assert "**** **** **** 4242" in out
    assert "s*********@example.com" in out
    assert "***-**-6789" in out


def test_secrets_never_get_a_partial_reveal():
    out = redact(f"key {fx.AWS_KEY}", mode="partial").text
    assert out == "key [AWS_ACCESS_KEY]"


def test_pseudonyms_are_consistent_and_reversible():
    result = redact(TEXT, mode=Mode.PSEUDONYMIZE)
    assert result.text.count("<EMAIL_1>") == 2  # same person, same token
    assert "<EMAIL_2>" in result.text  # different person, different token
    assert result.vault.restore(result.text) == TEXT


def test_llm_round_trip():
    """The main use case: redact a prompt, let an LLM answer using the tokens, restore the answer."""
    prompt = redact("Draft a refund email to sara.ahmed@example.com for card 4242 4242 4242 4242", mode="pseudonymize")
    llm_answer = "To: <EMAIL_1>\nWe refunded your card <CREDIT_CARD_1>."
    assert prompt.vault.restore(llm_answer) == (
        "To: sara.ahmed@example.com\nWe refunded your card 4242 4242 4242 4242."
    )


def test_vault_survives_serialization_and_keeps_numbering():
    first = redact("a@x.io and b@x.io", mode="pseudonymize")
    vault = Vault.from_dict(json.loads(json.dumps(first.vault.to_dict())))
    second = redact("b@x.io and c@x.io", mode="pseudonymize", vault=vault)
    assert second.text == "<EMAIL_2> and <EMAIL_3>"
    assert vault.restore("<EMAIL_12>") == "<EMAIL_12>"  # unknown tokens are left alone


def test_hash_mode_is_keyed_and_deterministic():
    with pytest.raises(ValueError):
        redact(TEXT, mode="hash")
    a = redact("ssn 123-45-6789", mode="hash", hash_key=b"k1").text
    b = redact("ssn 123-45-6789", mode="hash", hash_key=b"k1").text
    c = redact("ssn 123-45-6789", mode="hash", hash_key=b"k2").text
    assert a == b != c
    assert a.startswith("ssn [US_SSN:")


def test_json_structure_and_paths():
    data = {"customers": [{"name": "Sara", "email": "sara@example.com", "age": 31}], "note": "card 4242424242424242"}
    findings = []
    out = redact_json(data, findings=findings)
    assert out == {"customers": [{"name": "Sara", "email": "[EMAIL]", "age": 31}], "note": "card [CREDIT_CARD]"}
    assert [(path, f.kind) for path, f in findings] == [
        ("$.customers[0].email", Kind.EMAIL),
        ("$.note", Kind.CREDIT_CARD),
    ]


# --------------------------------------------------------------------------- CLI


def test_cli_scan_exit_codes_and_no_secret_leaks(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text(f"user=sara@example.com\nkey={fx.GITHUB_TOKEN}\n")
    assert main(["scan", str(log)]) == 1
    out = capsys.readouterr().out
    assert f"{log}:1:6: EMAIL" in out
    assert fx.GITHUB_TOKEN not in out  # reports must not leak the secret they found

    clean = tmp_path / "clean.txt"
    clean.write_text("nothing to see here\n")
    assert main(["scan", str(clean)]) == 0


def test_cli_pseudonymize_then_restore(tmp_path, capsys):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("email sara@example.com")
    vault = tmp_path / "vault.json"
    main(["redact", str(prompt), "-m", "pseudonymize", "--vault", str(vault)])
    assert capsys.readouterr().out.strip() == "email <EMAIL_1>"
    assert oct(vault.stat().st_mode & 0o777) == "0o600"

    answer = tmp_path / "answer.txt"
    answer.write_text("Reply sent to <EMAIL_1>")
    main(["restore", str(answer), "--vault", str(vault)])
    assert capsys.readouterr().out == "Reply sent to sara@example.com"


def test_cli_json_input(tmp_path, capsys):
    f = tmp_path / "data.json"
    f.write_text(json.dumps({"email": "a@b.io", "n": 1}))
    main(["redact", str(f)])
    assert json.loads(capsys.readouterr().out) == {"email": "[EMAIL]", "n": 1}


# --------------------------------------------------------------------------- API


def test_api_round_trip():
    client = TestClient(app)
    r = client.post("/redact", json={"text": "mail sara@example.com"}).json()
    assert r["text"] == "mail <EMAIL_1>"
    assert r["counts"] == {"EMAIL": 1}
    restored = client.post("/restore", json={"text": "hi <EMAIL_1>", "vault": r["vault"]}).json()
    assert restored["text"] == "hi sara@example.com"
    scan = client.post("/scan", json={"text": "card 4242424242424242"}).json()
    assert scan["findings"][0]["kind"] == "CREDIT_CARD"
