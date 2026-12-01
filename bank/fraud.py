"""Fraud scoring: robust z-score on the amount, Local Outlier Factor on the pattern.

Same methods as app.py, without the Streamlit parts.
"""

from dataclasses import dataclass
from functools import lru_cache

import numpy as np
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROBUST_Z_LIMIT = 3.5
HISTORY_SIZE = 400


@dataclass(frozen=True)
class Score:
    robust_z: float
    lof_flagged: bool
    flagged: bool
    reason: str


def simulate_purchases(n: int, seed: int) -> dict[str, np.ndarray]:
    """Normal spending: log-normal amounts, daytime hours, 40% online."""
    rng = np.random.default_rng(seed)
    online = rng.random(n) < 0.4
    amount = np.where(
        online,
        rng.lognormal(np.log(60), 0.6, n),
        rng.lognormal(np.log(30), 0.5, n),
    )
    hour = np.where(online, rng.normal(17, 3.5, n), rng.normal(14, 3.0, n))
    return {"amount": amount, "hour": np.clip(np.round(hour), 7, 23), "online": online}


@lru_cache(maxsize=1)
def _history() -> dict[str, np.ndarray]:
    # fixed seed so the model and its scores repeat
    return simulate_purchases(HISTORY_SIZE, seed=42)


def _features(amount: np.ndarray, hour: np.ndarray, online: np.ndarray) -> np.ndarray:
    return np.column_stack([np.log1p(amount), hour, online.astype(float)])


@lru_cache(maxsize=1)
def _model():
    h = _history()
    model = make_pipeline(
        StandardScaler(),
        LocalOutlierFactor(n_neighbors=35, novelty=True, contamination=0.01),
    )
    return model.fit(_features(h["amount"], h["hour"], h["online"]))


def _robust_z(amount: float, online: bool) -> float:
    h = _history()
    baseline = np.log1p(h["amount"][h["online"] == online])
    median = np.median(baseline)
    mad = np.median(np.abs(baseline - median))
    return float(0.6745 * (np.log1p(amount) - median) / mad)


def score(amount: float, hour: int, online: bool) -> Score:
    z = _robust_z(amount, online)
    features = _features(np.array([amount]), np.array([hour]), np.array([online]))
    lof_flagged = bool(_model().predict(features)[0] == -1)
    if z > ROBUST_Z_LIMIT:
        reason = "amount far outside normal spending"
    elif lof_flagged:
        reason = "amount, time and channel unlike the cardholder's history"
    else:
        reason = "fits normal spending"
    return Score(round(z, 2), lof_flagged, z > ROBUST_Z_LIMIT or lof_flagged, reason)


def lof_details(amount: float, hour: int, online: bool) -> tuple[float, float]:
    """The Local Outlier Factor for one purchase and the score above which it is flagged."""
    model = _model()
    features = _features(np.array([amount]), np.array([hour]), np.array([online]))
    lof = float(-model.score_samples(features)[0])
    return lof, float(-model[-1].offset_)


def explain(amount: float, hour: int, online: bool) -> list[dict]:
    """How much each feature raises the purchase's Local Outlier Factor, largest first.

    Each feature in turn is reset to the cardholder's typical value while the others stay,
    and the drop in the score is that feature's impact. A negative impact means the
    feature makes the purchase look more normal.
    """
    h = _history()
    same_channel = h["online"] == online
    typical = {
        "amount": round(float(np.median(h["amount"][same_channel])), 2),
        "hour": int(np.median(h["hour"][same_channel])),
        "online": bool(h["online"].mean() > 0.5),
    }
    actual = {"amount": amount, "hour": hour, "online": online}
    rows = [actual] + [{**actual, name: value} for name, value in typical.items()]
    features = _features(
        np.array([r["amount"] for r in rows]),
        np.array([r["hour"] for r in rows]),
        np.array([r["online"] for r in rows]),
    )
    lof = -_model().score_samples(features)
    drivers = [
        {"feature": name, "value": actual[name], "typical": typical[name], "impact": impact}
        for name, impact in zip(typical, np.round(lof[0] - lof[1:], 2).tolist(), strict=True)
    ]
    return sorted(drivers, key=lambda d: d["impact"], reverse=True)


def describe(driver: dict) -> str:
    """One driver from explain() as plain text, e.g. "time 03:00 (usually 14:00)"."""
    value, typical = driver["value"], driver["typical"]
    if driver["feature"] == "amount":
        return f"amount ${value:,.2f} (usually ${typical:,.2f})"
    if driver["feature"] == "hour":
        return f"time {value:02d}:00 (usually {typical:02d}:00)"
    channels = {True: "online", False: "in store"}
    return f"channel {channels[value]} (usually {channels[typical]})"


def history() -> list[dict]:
    """The simulated past purchases the model learned from, for charting."""
    h = _history()
    return [
        {"amount": round(float(a), 2), "hour": int(hr), "online": bool(o)}
        for a, hr, o in zip(h["amount"], h["hour"], h["online"], strict=True)
    ]
