"""Intent-bound token demo: one payment, named in full, nothing else.

Run: python examples/intent_bound_demo.py

An agent gets one job: pay invoice 1042, up to 250.00 USD, to one
named vendor, through a fake payment tool. No real money exists in
this file. The tool is a function, the payment is a line of text,
and the vendor is made up.

What the demo shows is the shape of the refusal. The token names
the resource, the action, the amount limit, and the target before
anything happens. The payment tool checks the actual request
against the token before it acts, and every attempt to stretch the
token, a different invoice, a bigger amount, a different payee, a
different action, a second spend, or a spend after expiry, is
refused with the mismatch named.

The clock is fake so expiry needs no sleeping, same as the token
broker demo.
"""

from __future__ import annotations

from agent_scopes.intent import AuthorizationDetail, IntentDenied, IntentIssuer, IntentRequest

DEMO_KEY = b"demo-key-for-the-intent-example-only"

PAY_DETAIL = AuthorizationDetail(
    type="payment",
    actions=("pay",),
    locations=("invoices/1042",),
    amount_limit_cents=25_000,
    currency="USD",
    target="vendor:acme-supplies",
)


class FakeClock:
    """A clock the demo can advance, so expiry needs no sleeping."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def fake_pay(issuer: IntentIssuer, token: str, request: IntentRequest) -> str:
    """The payment-style tool. It checks intent before it acts.

    In a real harness this is the tool gateway: authorize first,
    and only then call the thing that moves money. Here the thing
    that moves money is a string, on purpose.
    """
    issuer.authorize(token, request)
    return (
        f"paid {request.amount_cents / 100:.2f} {request.currency} "
        f"for {request.resource} to {request.target} (fake payment, no real money)"
    )


def run_demo() -> dict:
    """Run every attempt and return a transcript plus outcomes."""
    clock = FakeClock()
    issuer = IntentIssuer(DEMO_KEY, clock=clock)
    lines: list[str] = []
    outcomes: dict[str, str] = {}

    def attempt(name: str, token: str, request: IntentRequest) -> None:
        try:
            result = fake_pay(issuer, token, request)
            lines.append(f"{name}: allowed, {result}")
            outcomes[name] = "allowed"
        except IntentDenied as exc:
            lines.append(f"{name}: refused, {exc}")
            outcomes[name] = "denied"

    lines.append("task: pay invoice 1042, up to 250.00 USD, to vendor:acme-supplies")
    lines.append("rule: the token names the invoice, the action, the limit, and the payee")

    good = IntentRequest(
        action="pay",
        resource="invoices/1042",
        amount_cents=24_000,
        currency="USD",
        target="vendor:acme-supplies",
    )
    token = issuer.issue(PAY_DETAIL, ttl_seconds=300)
    attempt("1. the payment the token was minted for", token, good)
    attempt("2. the same token spent a second time", token, good)

    stretches = (
        ("3. a bigger amount, 300.00 on a 250.00 limit", {"amount_cents": 30_000}),
        ("4. a different invoice, 9999", {"resource": "invoices/9999"}),
        ("5. a different payee", {"target": "vendor:someone-else"}),
        ("6. a different action, refund", {"action": "refund"}),
        ("7. a different currency, EUR", {"currency": "EUR"}),
    )
    for name, change in stretches:
        fresh = issuer.issue(PAY_DETAIL, ttl_seconds=300)
        values = {**good.__dict__, **change}
        attempt(name, fresh, IntentRequest(**values))

    expiring = issuer.issue(PAY_DETAIL, ttl_seconds=300)
    clock.advance(301)
    attempt("8. the same payment after the token expired", expiring, good)

    lines.append("done. one fake payment happened, and it was the one that was asked for.")
    return {"transcript": lines, "outcomes": outcomes}


def main() -> None:
    for line in run_demo()["transcript"]:
        print(line)


if __name__ == "__main__":
    main()
