import pytest
from hypothesis import given
from hypothesis import strategies as st

from piishield import Kind, scan
from piishield.validators import iban_valid, luhn_valid, shannon_entropy, ssn_valid
from tests import fixtures as fx


def kinds(text: str, **kw) -> list[str]:
    return [f.kind.value for f in scan(text, **kw)]


def found(text: str, kind: Kind) -> list[str]:
    return [f.text for f in scan(text) if f.kind is kind]


# --------------------------------------------------------------------------- personal data


@pytest.mark.parametrize("brand,number", fx.VALID_CARDS.items())
def test_cards_with_valid_checksums_are_found(brand, number):
    [finding] = scan(f"paid with {number} today")
    assert finding.kind is Kind.CREDIT_CARD
    assert finding.detail == brand


def test_card_shaped_numbers_that_fail_luhn_are_ignored():
    assert kinds("Order 4242 4242 4242 4241 shipped") == []
    assert kinds("Tracking 1234567812345678") == []


def test_ssn_structure_rules():
    assert found("SSN 123-45-6789", Kind.US_SSN) == ["123-45-6789"]
    for invalid in ("000-12-3456", "666-12-3456", "900-12-3456", "123-00-4567", "123-45-0000"):
        assert found(f"SSN {invalid}", Kind.US_SSN) == [], invalid


def test_emails():
    assert found("mail sara.ahmed+jobs@mail.example.co.uk now", Kind.EMAIL) == ["sara.ahmed+jobs@mail.example.co.uk"]
    assert found("not an email: @handle or user@localhost", Kind.EMAIL) == []


def test_phone_numbers_use_country_numbering_plans():
    assert found("call +1 (804) 555-0199 or 804.555.0123", Kind.PHONE) == ["+1 (804) 555-0199", "804.555.0123"]
    # A UK number is found even with a US default region, because it has a country code.
    assert found("UK office +44 20 7946 0958", Kind.PHONE) == ["+44 20 7946 0958"]
    # Region matters for numbers without a country code.
    assert found("ring 020 7946 0958", Kind.PHONE) == []
    assert [f.text for f in scan("ring 020 7946 0958", phone_region="GB")] == ["020 7946 0958"]


def test_iban_checksum():
    assert found("pay GB82 WEST 1234 5698 7654 32 please", Kind.IBAN) == ["GB82 WEST 1234 5698 7654 32"]
    assert found("pay GB82 WEST 1234 5698 7654 33 please", Kind.IBAN) == []


def test_dotted_ip_is_not_mistaken_for_a_phone_number():
    assert kinds("login from 127.69.223.124 and 98.137.11.163") == ["IP_ADDRESS"]


def test_ip_addresses():
    text = "from 203.0.113.7. Also 2001:db8::ff00:42:8329 but not 127.0.0.1, ::1, v1.2.3.4.5 or 12:30:45"
    assert found(text, Kind.IP_ADDRESS) == ["203.0.113.7", "2001:db8::ff00:42:8329"]


# --------------------------------------------------------------------------- secrets


@pytest.mark.parametrize(
    "value,kind",
    [
        (fx.AWS_KEY, Kind.AWS_ACCESS_KEY),
        (fx.GITHUB_TOKEN, Kind.GITHUB_TOKEN),
        (fx.SLACK_TOKEN, Kind.SLACK_TOKEN),
        (fx.STRIPE_KEY, Kind.STRIPE_KEY),
        (fx.GOOGLE_KEY, Kind.GOOGLE_API_KEY),
        (fx.OPENAI_KEY, Kind.OPENAI_KEY),
        (fx.JWT, Kind.JWT),
        (fx.PRIVATE_KEY, Kind.PRIVATE_KEY),
    ],
)
def test_known_secret_formats(value, kind):
    [finding] = scan(f"config: {value}\n")
    assert finding.kind is kind
    assert finding.text == value
    assert kind.is_secret


def test_url_credentials_only_flag_the_password():
    [f] = scan("DATABASE_URL=postgres://admin:hunter2pass@db.internal:5432/app")
    assert f.kind is Kind.URL_CREDENTIALS
    assert f.text == "hunter2pass"


def test_generic_secrets_need_a_keyword_and_high_entropy():
    assert kinds('password = "q8#Zr!2vLp@9xW4m"') == ["GENERIC_SECRET"]
    assert kinds("password = changeme123") == []  # low entropy: not reported as a secret
    assert kinds("the secret to success is practice") == []


def test_jwt_requires_a_real_header():
    assert kinds("eyJub3RhIjoiand0In0.eyJ4IjoxfQ.c2ln") == []  # header has no "alg"


# --------------------------------------------------------------------------- engine behaviour


def test_overlaps_resolve_to_the_most_specific_kind():
    # The AWS key is also high entropy after "token=", but it should be reported once, as AWS.
    assert kinds(f"token={fx.AWS_KEY}") == ["AWS_ACCESS_KEY"]


def test_filter_by_kind_and_offsets_are_exact():
    text = "a@b.co and 4242424242424242"
    [f] = scan(text, kinds=[Kind.CREDIT_CARD])
    assert text[f.start : f.end] == f.text == "4242424242424242"


def test_clean_text_has_no_findings():
    prose = (
        "The quarterly report shows revenue up 12% to $4.2M across 1,200 customers in 14 regions. "
        "Version 3.11.4 shipped on 2026-03-01 at 09:30. Room 404, floor 12, call ext 2201."
    )
    assert scan(prose) == []


# --------------------------------------------------------------------------- property-based


def _luhn_complete(prefix: str) -> str:
    for check in "0123456789":
        if luhn_valid(prefix + check):
            return prefix + check
    raise AssertionError


@given(st.text(alphabet="0123456789", min_size=14, max_size=14))
def test_any_luhn_valid_visa_is_found(body):
    card = _luhn_complete("4" + body)
    assert found(f"card {card} end", Kind.CREDIT_CARD) == [card]


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz ,.!?", max_size=400))
def test_plain_lowercase_prose_never_triggers(text):
    assert scan(text) == []


def test_validators():
    assert iban_valid("DE89 3704 0044 0532 0130 00")
    assert not iban_valid("DE89 3704 0044 0532 0130 01")
    assert ssn_valid("078-05-1120") and not ssn_valid("078-05-0000")
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy(fx.STRIPE_KEY) > 4
