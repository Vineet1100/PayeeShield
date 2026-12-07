"""Signed webhooks: merchants get payment results they can trust, and only once."""

import json
import secrets
import time
from dataclasses import replace

import httpx
import pytest

from bank.config import ConfigError, _clients
from bank.webhooks import SIGNATURE_HEADER, Receiver, WebhookError, signature_header
from tests.test_payments import PAN, answer, pay_online, tap

SECRET = secrets.token_bytes(32)
BODY = b'{"id":"evt_1","type":"payment.approved"}'


def header(body=BODY, secret=SECRET, timestamp=None):
    return signature_header(secret, body, int(time.time()) if timestamp is None else timestamp)


def test_signed_webhook_is_accepted():
    assert Receiver(SECRET).verify(header(), BODY)["id"] == "evt_1"


@pytest.mark.parametrize(
    "sent_header,body",
    [
        (header(), BODY.replace(b"approved", b"declined")),  # changed in transit
        (header(secret=secrets.token_bytes(32)), BODY),  # signed by someone else
        (header(timestamp=int(time.time()) - 3600), BODY),  # captured an hour ago
        ("v1=" + "0" * 64, BODY),  # no timestamp
        ("garbage", BODY),
    ],
)
def test_forged_or_stale_webhooks_are_rejected(sent_header, body):
    with pytest.raises(WebhookError):
        Receiver(SECRET).verify(sent_header, body)


def test_replayed_webhook_is_rejected():
    receiver = Receiver(SECRET)
    sent = header()
    receiver.verify(sent, BODY)
    with pytest.raises(WebhookError, match="replayed"):
        receiver.verify(sent, BODY)


@pytest.fixture
def waits(monkeypatch):
    """Records the retry backoff instead of sleeping through it."""
    slept = []
    monkeypatch.setattr("bank.webhooks.time.sleep", slept.append)
    return slept


@pytest.fixture
def merchant_inbox(app, settings, waits):
    """Gives both merchants a webhook endpoint and collects what the bank sends them."""
    inbox = []
    for cid in ("merchant-pos", "merchant-web"):
        merchant = replace(
            settings.clients[cid],
            webhook_url=f"https://{cid}.example.com/hooks",
            webhook_secret=secrets.token_bytes(32),
        )
        settings.clients[cid] = merchant

    def endpoint(request: httpx.Request) -> httpx.Response:
        inbox.append(request)
        return httpx.Response(200)

    app.state.webhook_http = httpx.Client(transport=httpx.MockTransport(endpoint))
    return inbox


def received(settings, request: httpx.Request) -> dict:
    merchant = request.url.host.split(".")[0]
    receiver = Receiver(settings.clients[merchant].webhook_secret)
    return receiver.verify(request.headers[SIGNATURE_HEADER], request.content)


def test_in_store_result_is_sent_as_a_signed_webhook(clients, settings, merchant_inbox):
    assert tap(clients, settings) == "00"
    assert tap(clients, settings, atc=1) == "05"  # replayed cryptogram
    events = [received(settings, r) for r in merchant_inbox]
    assert [e["type"] for e in events] == ["payment.approved", "payment.declined"]
    assert events[0]["data"] == {
        "merchant_id": "corner-market",
        "channel": "in_store",
        "amount": "42.50",
        "response_code": "00",
    }
    # merchants get the generic code only: no card number, token or decline reason
    sent = b"".join(r.content for r in merchant_inbox)
    assert PAN.encode() not in sent and b"tok_" not in sent and b"replayed" not in sent


def test_online_result_goes_to_the_checkout_after_approval(clients, settings, cvv, merchant_inbox):
    approval_id = pay_online(clients, cvv)["approval_id"]
    assert merchant_inbox == []  # nothing final yet
    assert answer(clients, settings, approval_id, "approve") == "00"
    [request] = merchant_inbox
    assert request.url.host == "merchant-web.example.com"
    event = received(settings, request)
    assert event["type"] == "payment.approved"
    assert event["data"]["approval_id"] == approval_id


def test_failed_delivery_is_retried_with_backoff(app, clients, settings, merchant_inbox, waits):
    def flaky(request):
        merchant_inbox.append(request)
        return httpx.Response(503 if len(merchant_inbox) < 3 else 200)

    app.state.webhook_http = httpx.Client(transport=httpx.MockTransport(flaky))
    assert tap(clients, settings) == "00"
    assert waits == [1, 2]
    # every attempt is the same event, so a merchant that got an earlier one drops the repeat
    receiver = Receiver(settings.clients["merchant-pos"].webhook_secret)
    first, *repeats = merchant_inbox
    receiver.verify(first.headers[SIGNATURE_HEADER], first.content)
    for request in repeats:
        with pytest.raises(WebhookError, match="replayed"):
            receiver.verify(request.headers[SIGNATURE_HEADER], request.content)
    report = clients["fraud-agent"].request("GET", "/v1/reports/webhook_dead_letters")
    assert report["rows"] == []


def test_undeliverable_webhook_goes_to_the_dead_letter_report(
    app, clients, settings, merchant_inbox, waits
):
    def down(request):
        raise httpx.ConnectError("merchant offline")

    app.state.webhook_http = httpx.Client(transport=httpx.MockTransport(down))
    assert tap(clients, settings) == "00"  # the payment stands either way
    assert waits == [1, 2, 4]
    with open(settings.audit_log_path) as f:
        records = [json.loads(line) for line in f]
    logged = records[-1]
    assert (logged["endpoint"], logged["delivered"], logged["attempts"]) == ("webhook", False, 4)
    [row] = clients["fraud-agent"].request("GET", "/v1/reports/webhook_dead_letters")["rows"]
    assert row["event_id"] == logged["event"]
    assert (row["merchant"], row["type"], row["attempts"], row["error"]) == (
        "merchant-pos",
        "payment.approved",
        4,
        "ConnectError",
    )


@pytest.mark.parametrize(
    "entry",
    [
        {"webhook_url": "http://shop.example.com/hooks", "webhook_secret": "w" * 40},
        {"webhook_url": "https://shop.example.com/hooks"},  # no secret
        {"webhook_url": "https://shop.example.com/hooks", "webhook_secret": "short"},
    ],
)
def test_unsafe_webhook_settings_stop_startup(entry):
    client = {"secret": "s" * 40, "scopes": ["authorize:online"]} | entry
    with pytest.raises(ConfigError):
        _clients(json.dumps({"shop": client}))
