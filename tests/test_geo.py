"""Impossible-travel rule: distances and the speed limit."""

import pytest

from bank.geo import MAX_TRAVEL_KMH, distance_km, impossible_travel

HOUR = 3600


def test_distance_matches_known_city_pairs():
    toronto, vancouver = (43.6532, -79.3832), (49.2827, -123.1207)
    assert distance_km(*toronto, *vancouver) == pytest.approx(3360, abs=10)
    assert distance_km(*toronto, *toronto) == 0


def test_too_fast_between_cities_is_flagged():
    title = impossible_travel("corner-market", 0, "harbour-books", 0.5 * HOUR)
    assert title == "impossible travel: Toronto to Vancouver, 3,359 km in 30 min"


def test_flight_time_between_cities_is_allowed():
    hours = 3359 / MAX_TRAVEL_KMH + 0.1
    assert impossible_travel("corner-market", 0, "harbour-books", hours * HOUR) is None


def test_same_city_and_unknown_merchants_are_skipped():
    assert impossible_travel("corner-market", 0, "corner-market", 0) is None
    assert impossible_travel("corner-market", 0, "northwind", 0) is None
