"""Merchant risk rule: high-risk history and large first purchases."""

from decimal import Decimal

from bank.merchants import merchant_risk


def history(attempts, flagged, card_payments=1):
    return {"attempts": attempts, "flagged": flagged, "card_payments": card_payments}


def test_mostly_declined_merchant_is_high_risk():
    title = merchant_risk(history(6, 3), Decimal(20))
    assert title == "high-risk merchant: 3 of 6 past attempts declined or flagged"


def test_short_or_clean_history_is_not_high_risk():
    assert merchant_risk(history(4, 4), Decimal(20)) is None
    assert merchant_risk(history(10, 4), Decimal(20)) is None


def test_only_large_first_purchases_are_flagged():
    assert merchant_risk(history(0, 0, 0), Decimal(500)) == (
        "first purchase at a new merchant, $500.00"
    )
    assert merchant_risk(history(0, 0, 0), Decimal("499.99")) is None
    assert merchant_risk(history(3, 0, 1), Decimal(900)) is None
