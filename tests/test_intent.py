"""Intent-bound tokens bind the arguments, not just the tool.

Unit tests for the issuer plus the demo test: every stretch the
walkthrough promises is refused, and the one payment the token was
minted for goes through exactly once.
"""

import importlib.util
from pathlib import Path

import pytest

from agent_scopes.intent import (
    AuthorizationDetail,
    IntentDenied,
    IntentIssuer,
    IntentRequest,
)

KEY = b"test-key-for-intent-tokens-0123456789"
DETAIL = AuthorizationDetail(
    type="payment",
    actions=("pay",),
    locations=("invoices/1042",),
    amount_limit_cents=25_000,
    currency="USD",
    target="vendor:acme-supplies",
)
GOOD = IntentRequest(
    action="pay",
    resource="invoices/1042",
    amount_cents=24_000,
    currency="USD",
    target="vendor:acme-supplies",
)

DEMO = Path(__file__).resolve().parent.parent / "examples" / "intent_bound_demo.py"


def load_demo():
    spec = importlib.util.spec_from_file_location("intent_bound_demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_intended_request_passes_and_spends_the_token():
    issuer = IntentIssuer(KEY)
    token = issuer.issue(DETAIL)
    decision = issuer.authorize(token, GOOD)
    assert decision.ok
    with pytest.raises(IntentDenied, match="already spent"):
        issuer.authorize(token, GOOD)


def test_a_failed_check_does_not_spend_the_token():
    issuer = IntentIssuer(KEY)
    token = issuer.issue(DETAIL)
    with pytest.raises(IntentDenied):
        issuer.authorize(token, IntentRequest(**{**GOOD.__dict__, "amount_cents": 99_999}))
    assert issuer.authorize(token, GOOD).ok


def test_amount_at_the_limit_passes_and_one_cent_over_fails():
    issuer = IntentIssuer(KEY)
    at_limit = IntentRequest(**{**GOOD.__dict__, "amount_cents": 25_000})
    assert issuer.check(issuer.issue(DETAIL), at_limit).ok
    over = IntentRequest(**{**GOOD.__dict__, "amount_cents": 25_001})
    with pytest.raises(IntentDenied, match="exceeds the intent limit"):
        issuer.check(issuer.issue(DETAIL), over)


def test_every_named_field_is_enforced():
    issuer = IntentIssuer(KEY)
    cases = (
        ({"resource": "invoices/9999"}, "not one of the intent locations"),
        ({"target": "vendor:other"}, "does not match the intent target"),
        ({"action": "refund"}, "is not in the intent"),
        ({"currency": "EUR"}, "does not match the intent currency"),
        ({"amount_cents": None}, "states no amount"),
    )
    for change, fragment in cases:
        request = IntentRequest(**{**GOOD.__dict__, **change})
        with pytest.raises(IntentDenied, match=fragment):
            issuer.check(issuer.issue(DETAIL), request)


def test_tampered_and_expired_tokens_fail():
    now = [1_700_000_000.0]
    issuer = IntentIssuer(KEY, clock=lambda: now[0])
    token = issuer.issue(DETAIL, ttl_seconds=300)
    with pytest.raises(IntentDenied, match="signature"):
        issuer.check(token[:-4] + "0000", GOOD)
    now[0] += 301
    with pytest.raises(IntentDenied, match="expired"):
        issuer.check(token, GOOD)


def test_short_keys_and_amount_without_currency_are_refused():
    with pytest.raises(ValueError, match="at least 16 bytes"):
        IntentIssuer(b"short")
    with pytest.raises(ValueError, match="needs a currency"):
        AuthorizationDetail(
            type="payment", actions=("pay",), locations=("x",), amount_limit_cents=100
        )


def test_a_detail_without_an_amount_checks_action_and_place_only():
    detail = AuthorizationDetail(type="file", actions=("read",), locations=("files/a.txt",))
    issuer = IntentIssuer(KEY)
    token = issuer.issue(detail)
    assert issuer.authorize(token, IntentRequest(action="read", resource="files/a.txt")).ok


def test_demo_one_payment_and_every_stretch_refused():
    outcomes = load_demo().run_demo()["outcomes"]
    assert outcomes["1. the payment the token was minted for"] == "allowed"
    assert all(value == "denied" for key, value in outcomes.items() if not key.startswith("1."))
