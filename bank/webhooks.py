"""Signed payment webhooks to merchants, and the check a merchant runs when one arrives.

The signature covers a timestamp and the exact body, so a captured webhook can't be
changed, and the receiver refuses old timestamps and event ids it has already seen,
so it can't be replayed either. Each merchant has its own webhook secret, separate
from the key it signs API requests with.
"""

import hashlib
import hmac
import json
import secrets
import time

import httpx

from .security import NonceCache, signatures_match

SIGNATURE_HEADER = "X-Webhook-Signature"
TOLERANCE_SECONDS = 300


class WebhookError(ValueError):
    pass


def sign(secret: bytes, timestamp: int, body: bytes) -> str:
    return hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def signature_header(secret: bytes, body: bytes, timestamp: int) -> str:
    return f"t={timestamp},v1={sign(secret, timestamp, body)}"


def payment_event(code: str, tx, approval_id: str | None = None) -> dict:
    """The result a merchant gets: the generic response code, never the card or the reason."""
    data = {
        "merchant_id": tx.merchant_id,
        "channel": tx.channel,
        "amount": str(tx.amount),
        "response_code": code,
    }
    if approval_id:
        data["approval_id"] = approval_id
    return {
        "id": "evt_" + secrets.token_hex(12),
        "type": "payment.approved" if tx.approved else "payment.declined",
        "created": int(tx.at),
        "data": data,
    }


def deliver(http: httpx.Client, url: str, secret: bytes, event: dict) -> bool:
    body = json.dumps(event, separators=(",", ":")).encode()
    headers = {
        "Content-Type": "application/json",
        SIGNATURE_HEADER: signature_header(secret, body, int(time.time())),
    }
    try:
        response = http.post(url, content=body, headers=headers)
    except httpx.HTTPError:
        return False
    return response.is_success


class Receiver:
    """What a merchant runs on its webhook endpoint before trusting an event."""

    def __init__(self, secret: bytes):
        self.secret = secret
        self._seen = NonceCache(ttl_seconds=TOLERANCE_SECONDS * 2)

    def verify(self, header: str, body: bytes) -> dict:
        try:
            parts = dict(item.split("=", 1) for item in header.split(","))
            timestamp, given = int(parts["t"]), parts["v1"]
        except (KeyError, ValueError):
            raise WebhookError("malformed signature header") from None
        # signature first, so nothing about an unsigned body is trusted or parsed
        if not signatures_match(sign(self.secret, timestamp, body), given):
            raise WebhookError("bad signature")
        if abs(time.time() - timestamp) > TOLERANCE_SECONDS:
            raise WebhookError("stale webhook")
        event = json.loads(body)
        if not self._seen.use(event["id"]):
            raise WebhookError("replayed webhook")
        return event
