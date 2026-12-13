# Intent-bound tokens walkthrough

The runnable demo lives at `examples/intent_bound_demo.py`:

```bash
python examples/intent_bound_demo.py
```

The library code behind it is `agent_scopes.intent`, written in
the spirit of RFC 9396, rich authorization requests. RFC 9396 is
the OAuth extension that replaces a broad scope string with an
authorization detail: a type, a set of actions, exact locations,
and the fine print that matters for that type. This repo is not an
OAuth server. It borrows the shape, because the shape is the part
agent tooling is missing.

## The gap this closes

A scoped lease from the broker says an agent may use a tool on a
resource. It says nothing about the arguments. For a payment-style
tool, the arguments are the whole risk: how much, for what, and to
whom. A lease that allows paying in general allows paying the
wrong invoice, for too much, to the wrong payee, as long as the
tool and resource names line up.

An intent token names those arguments before anything happens:

- action: `pay`
- location: `invoices/1042`, one exact invoice, no glob
- amount limit: 25,000 cents in USD (250.00)
- target: `vendor:acme-supplies`
- expiry: five minutes, and single use

## What happens, step by step

1. The one payment the token was minted for, 240.00 USD for
   invoice 1042 to the named vendor, goes through. It is a fake
   payment: the tool is a function and no real money exists in
   the demo.
2. Spending the same token a second time is refused. The token
   was spent by the first authorize call.
3. Five fresh tokens are each stretched one way: an amount over
   the limit, a different invoice, a different payee, a refund
   instead of a pay, and a different currency. Each is refused
   with the mismatch named, and a failed check does not spend
   the token it was tried against.
4. A token checked after its five minutes is refused as expired.

The gateway pattern is the important part: the tool calls
`issuer.authorize(token, request)` with the actual request first,
and only acts when that call passes. The check is cheap and local;
the discipline of calling it before acting is the security
property.

## Using it in your own harness

```python
from agent_scopes.intent import AuthorizationDetail, IntentIssuer, IntentRequest

issuer = IntentIssuer(key_from_your_secret_store)
detail = AuthorizationDetail(
    type="payment",
    actions=("pay",),
    locations=("invoices/1042",),
    amount_limit_cents=25_000,
    currency="USD",
    target="vendor:acme-supplies",
)
token = issuer.issue(detail, ttl_seconds=300)

# Inside the tool gateway, before the tool acts:
issuer.authorize(token, IntentRequest(
    action="pay", resource="invoices/1042",
    amount_cents=24_000, currency="USD", target="vendor:acme-supplies",
))
```

Amounts are integer cents, never floats, so a limit means exactly
what it says. A detail with no amount limit checks action,
location, and target only, which is the right shape for file and
data actions.

## What this does not prove

- The signature is HMAC-SHA256. Whoever holds the key can mint
  tokens as well as verify them, so the key belongs on the
  gateway side, never in the agent context. That is the same
  placement rule as the broker backends.
- The token is a bearer token for its short life. Scope, amount,
  target, expiry, and single use shrink what a leak can do; they
  do not make a leak harmless.
- Nothing here moves, holds, or simulates real money beyond a
  printed line. Wiring authorize() in front of a real payment
  API, and keeping its keys safe, is production work this demo
  deliberately does not do.
- If a gateway skips the authorize call, the token checks
  nothing. Enforcement lives at that call.
