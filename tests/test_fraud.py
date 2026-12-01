"""Alert explanations: which feature pushed a purchase over the line."""

from bank import fraud


def test_night_purchase_is_blamed_on_the_hour():
    top = fraud.explain(42.5, 3, False)[0]
    assert top["feature"] == "hour" and top["impact"] > 0.5
    assert fraud.describe(top) == "time 03:00 (usually 14:00)"


def test_large_purchase_is_blamed_on_the_amount():
    top = fraud.explain(1200, 14, True)[0]
    assert top["feature"] == "amount" and top["value"] == 1200
    assert fraud.describe(top).startswith("amount $1,200.00 (usually $")


def test_normal_purchase_has_no_strong_driver():
    assert all(abs(d["impact"]) < 0.2 for d in fraud.explain(42.5, 12, False))


def test_drivers_cover_every_feature_largest_first():
    drivers = fraud.explain(480, 3, False)
    assert {d["feature"] for d in drivers} == {"amount", "hour", "online"}
    assert [d["impact"] for d in drivers] == sorted((d["impact"] for d in drivers), reverse=True)


def test_channel_is_described_in_words():
    driver = {"feature": "online", "value": True, "typical": False, "impact": 0.1}
    assert fraud.describe(driver) == "channel online (usually in store)"
