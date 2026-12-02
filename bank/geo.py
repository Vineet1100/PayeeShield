"""Impossible travel: two in-store payments too far apart for the time between them.

A real bank gets each terminal's location from the acquirer; here it is a fixed table.
Online merchants and unknown terminals have no location, so the rule skips them.
"""

import math

MAX_TRAVEL_KMH = 900  # about airliner cruising speed
EARTH_RADIUS_KM = 6371

MERCHANT_CITIES = {
    "corner-market": ("Toronto", 43.6532, -79.3832),
    "plateau-cafe": ("Montreal", 45.5019, -73.5674),
    "stampede-outfitters": ("Calgary", 51.0447, -114.0719),
    "harbour-books": ("Vancouver", 49.2827, -123.1207),
}


def distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle (haversine) distance."""
    lat1, lon1, lat2, lon2 = map(math.radians, (lat1, lon1, lat2, lon2))
    h = (
        math.sin((lat2 - lat1) / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    )
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(h))


def impossible_travel(prev_merchant: str, prev_at: float, merchant: str, at: float) -> str | None:
    """An alert title if nobody could get from the first merchant to the second in time."""
    if prev_merchant not in MERCHANT_CITIES or merchant not in MERCHANT_CITIES:
        return None
    from_city, *from_point = MERCHANT_CITIES[prev_merchant]
    to_city, *to_point = MERCHANT_CITIES[merchant]
    km = distance_km(*from_point, *to_point)
    hours = max(at - prev_at, 0) / 3600
    if km <= MAX_TRAVEL_KMH * hours:
        return None
    return f"impossible travel: {from_city} to {to_city}, {km:,.0f} km in {hours * 60:.0f} min"
