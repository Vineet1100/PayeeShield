"""Signed payment webhooks to merchants, and the check a merchant runs when one arrives.

The signature covers a timestamp and the exact body, so a captured webhook can't be
changed, and the receiver refuses old timestamps and event ids it has already seen,
so it can't be replayed either. Each merchant has its own webhook secret, separate
from the key it signs API requests with.

The header names the key id that signed it, and a receiver can hold several keys, so
a merchant can add a new secret, have the bank switch to it, and keep accepting events
signed with the old one until those are no longer in flight.

A failed delivery is retried with exponential backoff. Every attempt carries the same
event id, so a merchant that did get an earlier attempt drops the repeat.
"""

import hashlib
import hmac
import json
import secrets
import time

import httpx

from .security import DEFAULT_KEY_ID, NonceCache, signatures_match

SIGNATURE_HEADER = "X-Webhook-Signature"
TOLERANCE_SECONDS = 300
RETRY_DELAYS = (1, 2, 4)  # seconds before each retry


class WebhookError(ValueError):
    pass


def sign(secret: bytes, timestamp: int, body: bytes) -> str:
    return hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def signature_header(key_id: str, secret: bytes, body: bytes, timestamp: int) -> str:
    return f"t={timestamp},kid={key_id},v1={sign(secret, timestamp, body)}"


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


def deliver(http: httpx.Client, url: str, key_id: str, secret: bytes, event: dict) -> str | None:
    """Posts the event once. Returns why it failed, or None if the merchant accepted it."""
    body = json.dumps(event, separators=(",", ":")).encode()
    headers = {
        "Content-Type": "application/json",
        SIGNATURE_HEADER: signature_header(key_id, secret, body, int(time.time())),
    }
    try:
        response = http.post(url, content=body, headers=headers)
    except httpx.HTTPError as exc:
        return type(exc).__name__
    return None if response.is_success else f"HTTP {response.status_code}"


def send(
    http: httpx.Client, url: str, key_id: str, secret: bytes, event: dict, sleep=None
) -> tuple[int, str | None]:
    """Delivers the event, retrying after each delay in RETRY_DELAYS.

    Returns the number of attempts and the last error, or None once delivered. The live
    demo passes a ``sleep`` that doesn't block, so a page request never waits on backoff.
    """
    error = deliver(http, url, key_id, secret, event)
    attempts = 1
    for delay in RETRY_DELAYS:
        if error is None:
            break
        (sleep or time.sleep)(delay)
        error = deliver(http, url, key_id, secret, event)
        attempts += 1
    return attempts, error


class Receiver:
    """What a merchant runs on its webhook endpoint before trusting an event.

    ``keys`` maps key id to secret. Hold the old and new ids while rotating, then drop the old.
    """

    def __init__(self, keys: dict[str, bytes]):
        self.keys = keys
        self._seen = NonceCache(ttl_seconds=TOLERANCE_SECONDS * 2)

    def verify(self, header: str, body: bytes) -> dict:
        try:
            parts = dict(item.split("=", 1) for item in header.split(","))
            timestamp, given = int(parts["t"]), parts["v1"]
        except (KeyError, ValueError):
            raise WebhookError("malformed signature header") from None
        secret = self.keys.get(parts.get("kid", DEFAULT_KEY_ID))
        if secret is None:
            raise WebhookError("unknown key id")
        # signature first, so nothing about an unsigned body is trusted or parsed
        if not signatures_match(sign(secret, timestamp, body), given):
            raise WebhookError("bad signature")
        if abs(time.time() - timestamp) > TOLERANCE_SECONDS:
            raise WebhookError("stale webhook")
        event = json.loads(body)
        if not self._seen.use(event["id"]):
            raise WebhookError("replayed webhook")
        return event
