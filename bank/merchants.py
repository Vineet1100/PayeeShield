"""Merchant risk: purchases at merchants with a bad history, or large first purchases.

A merchant where most attempts get declined or flagged is often being used for card
testing, and a large first purchase at a merchant the card has never paid is a common
pattern for stolen card details.
"""

from decimal import Decimal

MIN_HISTORY = 5  # attempts before the share means anything
HIGH_RISK_SHARE = 0.5
NEW_MERCHANT_LIMIT = Decimal(500)


def merchant_risk(history, amount: Decimal) -> str | None:
    """An alert title for an approved purchase, from ``Ledger.merchant_history()``."""
    attempts, flagged = history["attempts"], history["flagged"]
    if attempts >= MIN_HISTORY and flagged / attempts >= HIGH_RISK_SHARE:
        return f"high-risk merchant: {flagged} of {attempts} past attempts declined or flagged"
    if history["card_payments"] == 0 and amount >= NEW_MERCHANT_LIMIT:
        return f"first purchase at a new merchant, ${amount:,.2f}"
    return None
