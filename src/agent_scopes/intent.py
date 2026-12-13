"""Intent-bound tokens, in the spirit of RFC 9396.

A normal scoped lease says: this agent may use this tool on this
resource. That still leaves the arguments wide open. A lease for a
payment tool does not say how much, or to whom.

RFC 9396 (rich authorization requests) fixes that shape for OAuth:
instead of a broad scope string, the client asks for an
authorization detail that names the type of action, the exact
locations, and the fine print that matters for that type. This
module applies the same idea locally, with no OAuth server and no
real money anywhere near it.

An intent token here binds, in one signed payload:

- the action (pay, not refund, not read),
- the exact resource (invoices/1042, not invoices/*),
- an amount limit in cents, when the detail carries one,
- the target the money or effect goes to, when named,
- an expiry, and a single-use token id.

The tool gateway calls authorize() with the actual request before
it acts. Anything that does not match the detail is refused with
the mismatches named. A token that was minted to pay one invoice
for up to an amount to one payee cannot be talked into paying a
different invoice, a bigger amount, a different payee, or doing a
different action, and it cannot be spent twice.

Honest limits, stated up front: the signature is HMAC-SHA256, so
anyone holding the key can mint as well as verify. The token is a
bearer token for its short life. And none of this helps if the
gateway does not call authorize() before acting; enforcement lives
at that call, the same way redeem() is the moment in the broker.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

__all__ = [
    "AuthorizationDetail",
    "IntentDecision",
    "IntentDenied",
    "IntentIssuer",
    "IntentRequest",
]


class IntentDenied(RuntimeError):
    """The request does not match the intent token. Carries reasons."""

    def __init__(self, reasons: tuple[str, ...]) -> None:
        self.reasons = reasons
        super().__init__("intent check failed: " + "; ".join(reasons))


@dataclass(frozen=True)
class AuthorizationDetail:
    """One RFC 9396 style authorization detail.

    `locations` are exact resource names, never globs: intent is
    about one specific thing. `amount_limit_cents` and `target` are
    optional because not every action moves money, but when either
    is set, the request has to state its value and match.
    """

    type: str
    actions: tuple[str, ...]
    locations: tuple[str, ...]
    amount_limit_cents: int | None = None
    currency: str | None = None
    target: str | None = None

    def __post_init__(self) -> None:
        if not self.type:
            raise ValueError("an authorization detail needs a type")
        if not self.actions:
            raise ValueError("an authorization detail needs at least one action")
        if not self.locations:
            raise ValueError("an authorization detail needs at least one location")
        if self.amount_limit_cents is not None and self.amount_limit_cents <= 0:
            raise ValueError("amount_limit_cents must be positive when set")
        if self.amount_limit_cents is not None and not self.currency:
            raise ValueError("an amount limit needs a currency")

    def to_dict(self) -> dict:
        out: dict = {
            "type": self.type,
            "actions": list(self.actions),
            "locations": list(self.locations),
        }
        if self.amount_limit_cents is not None:
            out["amount_limit_cents"] = self.amount_limit_cents
            out["currency"] = self.currency
        if self.target is not None:
            out["target"] = self.target
        return out

    @classmethod
    def from_dict(cls, data: dict) -> AuthorizationDetail:
        return cls(
            type=str(data["type"]),
            actions=tuple(str(a) for a in data["actions"]),
            locations=tuple(str(loc) for loc in data["locations"]),
            amount_limit_cents=data.get("amount_limit_cents"),
            currency=data.get("currency"),
            target=data.get("target"),
        )


@dataclass(frozen=True)
class IntentRequest:
    """What a tool is actually about to do, checked against a token."""

    action: str
    resource: str
    amount_cents: int | None = None
    currency: str | None = None
    target: str | None = None


@dataclass(frozen=True)
class IntentDecision:
    """The result of a check that did not raise."""

    ok: bool
    token_id: str = ""
    reasons: tuple[str, ...] = field(default_factory=tuple)


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class IntentIssuer:
    """Mints and checks intent-bound tokens under one HMAC key."""

    def __init__(
        self,
        key: bytes,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if len(key) < 16:
            raise ValueError("the intent key must be at least 16 bytes")
        self._key = key
        self._clock = clock
        self._spent: set[str] = set()

    def issue(self, detail: AuthorizationDetail, ttl_seconds: int = 300) -> str:
        """Mint a token string for exactly this authorization detail."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = int(self._clock())
        payload = {
            "v": 1,
            "jti": "intent-" + secrets.token_hex(8),
            "iat": now,
            "exp": now + int(ttl_seconds),
            "authorization_details": [detail.to_dict()],
        }
        body = _b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        return body + "." + self._sign(body)

    def _sign(self, body: str) -> str:
        return hmac.new(self._key, body.encode("ascii"), hashlib.sha256).hexdigest()

    def _parse(self, token: str) -> dict:
        try:
            body, signature = token.split(".", 1)
        except ValueError:
            raise IntentDenied(("token is malformed",)) from None
        if not hmac.compare_digest(signature, self._sign(body)):
            raise IntentDenied(("token signature does not verify",))
        try:
            payload = json.loads(_b64decode(body))
        except (ValueError, UnicodeDecodeError):
            raise IntentDenied(("token payload is not readable",)) from None
        if not isinstance(payload, dict) or payload.get("v") != 1:
            raise IntentDenied(("token version is not supported",))
        return payload

    def check(self, token: str, request: IntentRequest, consume: bool = False) -> IntentDecision:
        """Check a request against a token without spending it.

        With consume=True, a passing check also spends the token, so
        the same token can never authorize a second action. A failed
        check never spends the token.
        """
        payload = self._parse(token)
        reasons: list[str] = []
        token_id = str(payload.get("jti", ""))
        if self._clock() >= float(payload.get("exp", 0)):
            reasons.append("token has expired")
        if token_id in self._spent:
            reasons.append("token was already spent")
        details = payload.get("authorization_details") or []
        if len(details) != 1:
            reasons.append("token must carry exactly one authorization detail")
            raise IntentDenied(tuple(reasons))
        detail = AuthorizationDetail.from_dict(details[0])
        if request.action not in detail.actions:
            reasons.append(
                f"action {request.action!r} is not in the intent {list(detail.actions)!r}"
            )
        if request.resource not in detail.locations:
            reasons.append(f"resource {request.resource!r} is not one of the intent locations")
        if detail.amount_limit_cents is not None:
            if request.amount_cents is None:
                reasons.append("the request states no amount and the intent sets a limit")
            elif request.amount_cents > detail.amount_limit_cents:
                reasons.append(
                    f"amount {request.amount_cents} exceeds the intent limit "
                    f"{detail.amount_limit_cents}"
                )
            if request.currency != detail.currency:
                reasons.append(
                    f"currency {request.currency!r} does not match the intent "
                    f"currency {detail.currency!r}"
                )
        if detail.target is not None and request.target != detail.target:
            reasons.append(
                f"target {request.target!r} does not match the intent target {detail.target!r}"
            )
        if reasons:
            raise IntentDenied(tuple(reasons))
        if consume:
            self._spent.add(token_id)
        return IntentDecision(ok=True, token_id=token_id)

    def authorize(self, token: str, request: IntentRequest) -> IntentDecision:
        """Check and spend in one call. This is the gateway entry point."""
        return self.check(token, request, consume=True)
