"""The SQLite ledger: analytics reports, parameterized queries and persistence."""

import os
import sqlite3
import stat
import time
from dataclasses import replace
from decimal import Decimal

import pytest

from bank.core import Bank, Transaction
from bank.ledger import Ledger


def tx(**changes) -> Transaction:
    approved = Transaction(
        at=time.time(),
        channel="online",
        card_ref="tok_test",
        merchant_id="coffee-shop",
        amount=Decimal("25.00"),
        approved=True,
        reason="approved by cardholder",
        security_block=False,
        hour=13,
    )
    return replace(approved, **changes)


def blocked(**changes) -> Transaction:
    return tx(approved=False, security_block=True, reason="incorrect CVV", **changes)


@pytest.fixture
def ledger():
    ledger = Ledger()
    ledger.add_transaction(tx(amount=Decimal("10.00")))
    ledger.add_transaction(tx(amount=Decimal("20.50"), hour=9))
    ledger.add_transaction(blocked())
    ledger.add_transaction(tx(channel="in_store", amount=Decimal("4.25")))
    ledger.add_transaction(blocked(channel="in_store"))
    return ledger


def test_approval_rate_by_channel(ledger):
    assert ledger.report("approval_rate_by_channel") == [
        {"channel": "in_store", "attempts": 2, "approved": 1, "approval_rate_pct": 50.0},
        {"channel": "online", "attempts": 3, "approved": 2, "approval_rate_pct": 66.7},
    ]


def test_blocked_by_reason(ledger):
    assert ledger.report("blocked_by_reason") == [
        {"reason": "incorrect CVV", "channel": "in_store", "attempts": 1},
        {"reason": "incorrect CVV", "channel": "online", "attempts": 1},
    ]


def test_hourly_volume_counts_only_approved_spending(ledger):
    assert ledger.report("hourly_volume") == [
        {"hour": 9, "attempts": 1, "approved": 1, "approved_volume": 20.5},
        {"hour": 13, "attempts": 4, "approved": 2, "approved_volume": 14.25},
    ]


def test_approval_rate_by_minute_keeps_a_running_rate():
    ledger = Ledger()
    for t in (tx(at=600), tx(at=610), blocked(at=650), blocked(at=700), tx(at=800)):
        ledger.add_transaction(t)
    assert ledger.report("approval_rate_by_minute") == [
        {
            "minute": 600,
            "attempts": 3,
            "approved": 2,
            "approval_rate_pct": 66.7,
            "running_rate_pct": 66.7,
        },
        {
            "minute": 660,
            "attempts": 1,
            "approved": 0,
            "approval_rate_pct": 0.0,
            "running_rate_pct": 50.0,
        },
        {
            "minute": 780,
            "attempts": 1,
            "approved": 1,
            "approval_rate_pct": 100.0,
            "running_rate_pct": 60.0,
        },
    ]


def test_merchant_risk_ranks_by_declines_and_alerts(ledger):
    ledger.add_alert(ledger.add_transaction(tx(merchant_id="gift-cards")), "high", "x")
    assert ledger.report("merchant_risk") == [
        {
            "merchant_id": "gift-cards",
            "attempts": 1,
            "declined": 0,
            "alerted": 1,
            "risk_pct": 100.0,
        },
        {
            "merchant_id": "coffee-shop",
            "attempts": 5,
            "declined": 2,
            "alerted": 0,
            "risk_pct": 40.0,
        },
    ]


def test_merchant_history_counts_only_earlier_rows(ledger):
    later = ledger.add_transaction(tx(card_ref="tok_other"))
    history = ledger.merchant_history("coffee-shop", "tok_other", later)
    assert dict(history) == {"attempts": 5, "flagged": 2, "card_payments": 0}
    history = ledger.merchant_history("coffee-shop", "tok_test", later)
    assert history["card_payments"] == 3


def test_stats_are_exact_to_the_cent(ledger):
    assert ledger.stats() == {
        "attempts": 5,
        "approved": 3,
        "blocked": 2,
        "alerts": 0,
        "approved_volume": "34.75",
    }


def test_only_known_reports_can_run(ledger):
    with pytest.raises(ValueError, match="unknown report"):
        ledger.report("../bank/ledger")


def test_values_are_stored_as_data_not_sql():
    ledger = Ledger()
    hostile = "x'); DROP TABLE transactions; --"
    ledger.add_transaction(tx(merchant_id=hostile, reason=hostile))
    row = ledger._db.execute("SELECT merchant_id, reason FROM transactions").fetchone()
    assert tuple(row) == (hostile, hostile)


def test_keep_latest_drops_old_rows_their_alerts_and_dead_letters():
    ledger = Ledger()
    first = ledger.add_transaction(blocked())
    ledger.add_alert(first, "high", "card testing")
    kept = [ledger.add_transaction(tx()) for _ in range(2)]
    for n in range(3):
        event = {"id": f"evt_{n}", "type": "payment.approved"}
        ledger.add_dead_letter("coffee-shop", event, 4, "ConnectError")
    ledger.keep_latest(2)
    assert [r["id"] for r in ledger.transactions()] == kept
    assert ledger.stats()["alerts"] == 0
    assert [r["event_id"] for r in ledger.report("webhook_dead_letters")] == ["evt_2", "evt_1"]


@pytest.mark.parametrize(
    "bad",
    [{"amount": Decimal("-5.00")}, {"channel": "atm"}, {"hour": 24}],
    ids=["amount", "channel", "hour"],
)
def test_schema_rejects_impossible_rows(bad):
    with pytest.raises(sqlite3.IntegrityError):
        Ledger().add_transaction(tx(**bad))


def test_ledger_file_is_private_and_survives_a_restart(settings):
    Bank(settings).ledger.add_transaction(tx())
    mode = stat.S_IMODE(os.stat(settings.ledger_path).st_mode)
    assert mode == 0o600
    assert Bank(settings).stats()["attempts"] == 1


def failing(ledger) -> dict[str, str]:
    return {
        r["rule"]: r["transaction_ids"] for r in ledger.report("data_quality") if r["failing_rows"]
    }


def test_data_quality_passes_on_a_clean_ledger(ledger):
    assert len(ledger.report("data_quality")) == 5
    assert failing(ledger) == {}


def test_data_quality_reports_each_broken_rule():
    ledger = Ledger()
    now = time.time()
    ledger.add_transaction(tx(at=now - 100))
    ledger.add_transaction(tx(at=now - 90))  # same charge 10 seconds later
    ledger.add_transaction(tx(at=now - 200, amount=Decimal("5.00")))  # older than the row before
    ledger.add_transaction(tx(at=now + 3600, amount=Decimal("6.00")))
    ledger.add_transaction(tx(at=now + 3601, amount=Decimal("7.00"), security_block=True))
    # the schema refuses this row, so switch the check off to simulate an imported bad one
    ledger._db.execute("PRAGMA ignore_check_constraints = ON")
    ledger.add_transaction(tx(at=now + 3602, amount=Decimal("-1.00")))
    assert failing(ledger) == {
        "amount is not positive": "6",
        "timestamp earlier than the row before": "3",
        "timestamp in the future": "4, 5, 6",
        "approved but security-blocked": "5",
        "possible duplicate charge": "2",
    }


def test_duplicate_charge_needs_the_same_card_merchant_and_amount():
    ledger = Ledger()
    for changes in ({}, {"card_ref": "tok_other"}, {"merchant_id": "bakery"}, {"approved": False}):
        ledger.add_transaction(tx(at=1000, **changes))
    ledger.add_transaction(tx(at=1061))  # same charge, but over a minute later
    assert failing(ledger) == {}
