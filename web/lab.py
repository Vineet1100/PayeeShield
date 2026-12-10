"""The card lab's card, merchants and bank for one visitor, in Python.

Each browser gets its own ``CardLab``: its own TOTP secret, unlock window, failure
counters, pending approval, payment log and fraud alerts. The rules are the same as the
Streamlit app (``app.py``) and the bank API (``bank/``):

- the chip only pays for 15 s after the owner's fingerprint matches; 3 wrong fingers
  lock the sensor for 30 s
- online, the CVV is a 3-digit TOTP code that changes every 2 minutes; each code works
  once, an expired code is recognised as leaked data, and 3 wrong codes pause online
  payments for 60 s
- a valid CVV still needs the owner to approve the purchase within 60 s
- after every attempt the fraud monitor looks across the whole log for card testing,
  leaked data, denied purchases, impossible travel between in-store terminals, risky
  merchants and spending that doesn't fit the owner
- every result is sent to the merchant as a signed webhook, as the bank API does; one
  demo merchant's endpoint is busy and one is offline, so retries and dead letters show

Payment attempts are kept in an in-memory SQLite ledger, the same ``bank.ledger.Ledger``
the bank API uses, so the bank page can show the analytics SQL from ``queries/``.
"""

import itertools
import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from decimal import Decimal

import httpx
import pyotp

from bank import fraud, geo, merchants, webhooks
from bank.core import APPROVED, DECLINED, Transaction
from bank.cvv import DynamicCVV
from bank.ledger import REPORTS, Ledger
from bank.security import DEFAULT_KEY_ID

UNLOCK_SECONDS = 15
BIO_MAX_FAILURES, BIO_LOCK_SECONDS = 3, 30
CVV_STEP_SECONDS, CVV_DIGITS = 120, 3
CVV_MAX_FAILURES, CVV_LOCK_SECONDS = 3, 60
STALE_LOOKBACK_STEPS = 4
PUSH_SECONDS = 60
MAX_LEDGER = 300  # payment attempts kept per visitor; older ones are dropped
MAX_ALERTS = 100
BURST_SECONDS, BURST_COUNT = 5 * 60, 3

CARD_PAN = "4111111111111111"
CARD_REF = "tok_demo"  # the ledger stores a token, never the card number
LEDGER_CHANNELS = {"In-Store": "in_store", "Online": "online"}
PAGE_CHANNELS = {v: k for k, v in LEDGER_CHANNELS.items()}
MERCHANTS = {"In-Store": "corner-market", "Online": "northwind-electronics"}
# terminals the in-store mission can pick, each in a different city: "Corner Market, Toronto"
STORES = {m: f"{m.replace('-', ' ').title()}, {c[0]}" for m, c in geo.MERCHANT_CITIES.items()}
BUSY_ENDPOINTS = {"plateau-cafe"}  # turns away the first attempt of each webhook
OFFLINE_ENDPOINTS = {"harbour-books"}  # never answers, so its webhooks are dead-lettered


@dataclass
class Entry:
    id: int  # ledger row id, stable when old rows are dropped
    t: float  # unix time
    channel: str  # "In-Store" or "Online"
    amount: float
    ok: bool
    reason: str
    block: bool  # counted as a blocked fraud attempt
    hour: int  # the visitor's local hour, for the fraud model
    merchant: str
    webhook: str  # how the merchant webhook delivery went

    def public(self) -> dict:
        d = asdict(self)
        d["time"] = datetime.fromtimestamp(self.t, timezone.utc).isoformat()
        return d


@dataclass
class Alert:
    key: tuple[str, int]  # (rule, ledger row id), so each entry raises each alert once
    sev: str  # "high" or "med"
    title: str
    text: str
    t: float = field(default_factory=time.time)


@dataclass
class Pending:
    amount: float
    hour: int
    expires: float


class CardLab:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.totp = DynamicCVV(pyotp.random_base32(), digits=CVV_DIGITS, interval=CVV_STEP_SECONDS)
        self.unlocked_until = 0.0
        self.bio_fails = 0
        self.bio_locked_until = 0.0
        self.cvv_fails = 0
        self.online_blocked_until = 0.0
        self.used_steps: set[int] = set()
        self.pending: Pending | None = None
        self.db = Ledger()
        self.alerts: list[Alert] = []
        self._alert_keys: set[tuple[str, int]] = set()
        self.done: set[int] = set()
        self.lock = threading.Lock()
        # each merchant shares its own webhook secret with the bank and runs the real check
        self.webhook_secrets = {m: secrets.token_bytes(32) for m in {*MERCHANTS.values(), *STORES}}
        self.receivers = {
            m: webhooks.Receiver({DEFAULT_KEY_ID: k}) for m, k in self.webhook_secrets.items()
        }
        self.webhook_http = httpx.Client(
            transport=httpx.MockTransport(self._merchant_endpoint), trust_env=False
        )
        self.webhooks: dict[int, str] = {}  # ledger row id -> delivery outcome
        self._busy = False

    # ------------------------------------------------------------------ card
    def step(self) -> int:
        return int(self.clock() // CVV_STEP_SECONDS)

    def code_at(self, step: int) -> str:
        return self.totp.at(step * CVV_STEP_SECONDS)

    def cvv_now(self) -> str:
        return self.code_at(self.step())

    def scan(self, owner: bool) -> dict:
        """A fingerprint scan on the card's sensor. Only yes or no ever reaches the bank."""
        now = self.clock()
        if now < self.bio_locked_until:
            left = int(self.bio_locked_until - now + 0.999)
            return {
                "result": "locked",
                "message": f"Sensor is locked after 3 failed scans. Try again in {left} seconds.",
            }
        if owner:
            self.unlocked_until, self.bio_fails = now + UNLOCK_SECONDS, 0
            return {
                "result": "match",
                "message": "Fingerprint matched on the card. The chip is live for 15 seconds. Tap it at the terminal.",
            }
        self.bio_fails += 1
        if self.bio_fails >= BIO_MAX_FAILURES:
            self.bio_locked_until, self.bio_fails = now + BIO_LOCK_SECONDS, 0
            return {
                "result": "lockout",
                "message": "Third wrong finger. The sensor locks for 30 seconds, so a thief can't keep trying.",
            }
        return {
            "result": "fail",
            "message": f"Fingerprint rejected. That isn't the owner. {BIO_MAX_FAILURES - self.bio_fails} tries left before lockout.",
        }

    # ------------------------------------------------------------------ bank
    @property
    def ledger(self) -> list[Entry]:
        return [
            Entry(
                r["id"],
                r["at"],
                PAGE_CHANNELS[r["channel"]],
                r["amount_cents"] / 100,
                bool(r["approved"]),
                r["reason"],
                bool(r["security_block"]),
                r["hour"],
                r["merchant_id"],
                self.webhooks[r["id"]],
            )
            for r in self.db.transactions()
        ]

    def _record(
        self,
        channel: str,
        amount: float,
        ok: bool,
        reason: str,
        hour: int,
        block: bool = False,
        merchant: str | None = None,
    ) -> Entry:
        tx = Transaction(
            at=self.clock(),
            channel=LEDGER_CHANNELS[channel],
            card_ref=CARD_REF,
            merchant_id=merchant or MERCHANTS[channel],
            amount=Decimal(str(round(float(amount), 2))),
            approved=ok,
            reason=reason,
            security_block=block,
            hour=hour,
        )
        self.webhooks[self.db.add_transaction(tx)] = self._send_webhook(tx)
        self.db.keep_latest(MAX_LEDGER)
        entries = self.ledger
        self.webhooks = {k: v for k, v in self.webhooks.items() if k >= entries[0].id}
        self._monitor(entries)
        return entries[-1]

    def _send_webhook(self, tx: Transaction) -> str:
        """Tells the merchant the result, retrying as the bank API does, without the waits."""
        event = webhooks.payment_event(APPROVED if tx.approved else DECLINED, tx)
        url = f"https://{tx.merchant_id}.example.com/hooks"
        secret = self.webhook_secrets[tx.merchant_id]
        attempts, error = webhooks.send(
            self.webhook_http, url, DEFAULT_KEY_ID, secret, event, sleep=lambda _: None
        )
        if error:
            self.db.add_dead_letter(tx.merchant_id, event, attempts, error)
            return f"dead-lettered after {attempts} attempts"
        return "delivered" if attempts == 1 else f"delivered on attempt {attempts}"

    def _merchant_endpoint(self, request: httpx.Request) -> httpx.Response:
        merchant = request.url.host.split(".")[0]
        if merchant in OFFLINE_ENDPOINTS:
            raise httpx.ConnectError("merchant endpoint offline")
        if merchant in BUSY_ENDPOINTS:
            # turns away every other request: each event fails once, then the retry lands
            self._busy = not self._busy
            if self._busy:
                return httpx.Response(503)
        try:
            self.receivers[merchant].verify(
                request.headers[webhooks.SIGNATURE_HEADER], request.content
            )
        except webhooks.WebhookError:
            return httpx.Response(400)
        return httpx.Response(200)

    def tap(self, amount: float, hour: int, merchant: str = MERCHANTS["In-Store"]) -> Entry:
        left = self.unlocked_until - self.clock()
        if left <= 0:
            reason, ok = "Chip locked: fingerprint required", False
        else:
            reason, ok = f"Fingerprint verified, {int(left + 0.999)}s left", True
            self.done.add(1)
        return self._record("In-Store", amount, ok, reason, hour, block=not ok, merchant=merchant)

    def pay_online(self, pan: str, cvv: str, amount: float, hour: int) -> dict:
        """Check an online payment. Returns the logged entry, or a pending approval if the CVV is good."""
        now = self.clock()
        if self.pending:
            return {"status": "busy", "message": "A purchase is already waiting for approval."}
        if "".join(ch for ch in pan if ch.isdigit()) != CARD_PAN:
            return {"status": "invalid", "message": "Card number not recognised."}
        if now < self.online_blocked_until:
            left = int(self.online_blocked_until - now + 0.999)
            e = self._record(
                "Online",
                amount,
                False,
                "Online payments blocked after 3 wrong CVVs",
                hour,
                block=True,
            )
            return {
                "status": "declined",
                "entry": e,
                "message": f"Too many wrong codes. Online payments paused for {left}s.",
            }
        if not (len(cvv) == CVV_DIGITS and cvv.isdigit()):
            return {"status": "invalid", "message": "The CVV is 3 digits."}
        step = self.step()
        if secrets.compare_digest(cvv, self.code_at(step)):
            if step in self.used_steps:
                self.cvv_fails += 1
                e = self._record(
                    "Online", amount, False, "CVV already used (replay blocked)", hour, block=True
                )
                return {
                    "status": "declined",
                    "entry": e,
                    "message": "That code was already used. Each code works once.",
                }
            self.used_steps.add(step)
            self.cvv_fails = 0
            self.pending = Pending(
                amount=round(float(amount), 2), hour=hour, expires=now + PUSH_SECONDS
            )
            return {"status": "pending", "message": "CVV is valid. Approve the purchase to finish."}
        self.cvv_fails += 1
        stale = any(
            secrets.compare_digest(cvv, self.code_at(step - k))
            for k in range(1, STALE_LOOKBACK_STEPS + 1)
        )
        reason = (
            "CVV expired: matches an earlier window (likely leaked data)"
            if stale
            else "Incorrect CVV"
        )
        if self.cvv_fails >= CVV_MAX_FAILURES:
            self.online_blocked_until, self.cvv_fails = now + CVV_LOCK_SECONDS, 0
            reason += "; online payments paused 60s"
        e = self._record("Online", amount, False, reason, hour, block=True)
        return {"status": "declined", "entry": e, "message": reason, "stale": stale}

    def decide(self, decision: str) -> Entry | None:
        """The owner's answer to a pending approval: approve, badfinger, deny or timeout."""
        p = self.pending
        if p is None:
            return None
        self.pending = None
        if decision == "approve":
            self.done.add(2)
            return self._record(
                "Online", p.amount, True, "CVV valid, approved with fingerprint", p.hour
            )
        if decision == "badfinger":
            return self._record(
                "Online", p.amount, False, "Approval failed fingerprint check", p.hour, block=True
            )
        if decision == "timeout":
            return self._record("Online", p.amount, False, "No answer to approval request", p.hour)
        return self._record(
            "Online", p.amount, False, "Owner denied the purchase", p.hour, block=True
        )

    def expire_pending(self) -> None:
        if self.pending and self.clock() >= self.pending.expires:
            self.decide("timeout")

    # ------------------------------------------------------------------ attacks (mission 03)
    def attack_replay(self, hour: int) -> dict:
        old = self.code_at(self.step() - 2)
        res = self.pay_online(CARD_PAN, old, 249.99, hour)
        self.done.add(3)
        return dict(code=old, **res)

    def attack_card_testing(self, hour: int) -> list[Entry]:
        self.unlocked_until = 0.0
        self.done.add(3)
        return [self.tap(9.99 + i, hour) for i in range(3)]

    def attack_guess(self, hour: int) -> list[dict]:
        real, out = self.cvv_now(), []
        for _ in range(3):
            g = real
            while g == real:
                g = f"{secrets.randbelow(1000):03d}"
            out.append(dict(code=g, **self.pay_online(CARD_PAN, g, 19.99, hour)))
        self.done.add(3)
        return out

    # ------------------------------------------------------------------ fraud AI (mission 04)
    @staticmethod
    def judge(amount: float, hour: int, online: bool) -> dict:
        s = fraud.score(amount, hour, online)
        lof, limit = fraud.lof_details(amount, hour, online)
        return {
            "z": s.robust_z,
            "lof": round(lof, 3),
            "lof_limit": round(limit, 3),
            "outlier": s.robust_z > fraud.ROBUST_Z_LIMIT,
            "pattern": s.lof_flagged,
            "flagged": s.flagged,
            "reason": s.reason,
            "drivers": [
                {"text": fraud.describe(d), "impact": d["impact"]}
                for d in fraud.explain(amount, hour, online)
            ],
        }

    def judge_preset(self, amount: float, hour: int, online: bool) -> dict:
        j = self.judge(amount, hour, online)
        # caught the 3 AM lunch: mission complete
        if j["pattern"] and not j["outlier"] and hour < 6:
            self.done.add(4)
        return j

    # ------------------------------------------------------------------ fraud monitor
    def _monitor(self, entries: list[Entry]) -> None:
        # forget keys of rows the ledger has dropped, so the set stays as small as the ledger
        self._alert_keys = {k for k in self._alert_keys if k[1] >= entries[0].id}
        found: list[Alert] = []
        for ch in ("In-Store", "Online"):
            blocks = [e for e in entries if e.block and e.channel == ch]
            for n, e in enumerate(blocks):
                in_window = sum(1 for x in blocks[: n + 1] if e.t - x.t <= BURST_SECONDS)
                if in_window == BURST_COUNT:
                    found.append(
                        Alert(
                            ("burst", e.id),
                            "high",
                            f"3 blocked {ch.lower()} attempts in 5 minutes",
                            "Repeated failures in a short time look like someone testing a stolen card.",
                        )
                    )
        paid_in_store = [e for e in entries if e.ok and e.channel == "In-Store"]
        for prev, e in itertools.pairwise(paid_in_store):
            title = geo.impossible_travel(prev.merchant, prev.t, e.merchant, e.t)
            if title:
                found.append(
                    Alert(
                        ("travel", e.id),
                        "high",
                        title[0].upper() + title[1:],
                        "Nobody could get between those terminals that fast, so one of the "
                        "two cards is probably a clone.",
                    )
                )
        # only the newest entry, as in the bank API: a merchant's history changes after each payment
        last = entries[-1]
        if last.ok:
            history = self.db.merchant_history(last.merchant, CARD_REF, last.id)
            title = merchants.merchant_risk(history, Decimal(str(last.amount)))
            if title:
                text = (
                    "Most attempts at this merchant failed or were flagged, a sign that it's "
                    "used to test stolen cards."
                    if title.startswith("high-risk")
                    else "A large first purchase at a merchant the card has never paid is a "
                    "common pattern for stolen card details."
                )
                found.append(
                    Alert(("merchant", last.id), "med", title[0].upper() + title[1:], text)
                )
        for e in entries:
            if "expired" in e.reason:
                found.append(
                    Alert(
                        ("leak", e.id),
                        "high",
                        f"Stolen card data used online (${e.amount:,.2f})",
                        "Someone entered an old CVV, so the card details were probably leaked.",
                    )
                )
            if "denied" in e.reason:
                found.append(
                    Alert(
                        ("deny", e.id),
                        "high",
                        f"Purchase rejected by the owner (${e.amount:,.2f})",
                        "The CVV was right but the owner said it wasn't them. Their current code may have been phished.",
                    )
                )
            if (
                e.ok
                and ("z", e.id) not in self._alert_keys
                and ("lof", e.id) not in self._alert_keys
            ):
                s = fraud.score(e.amount, e.hour, e.channel == "Online")
                if s.robust_z > fraud.ROBUST_Z_LIMIT:
                    found.append(
                        Alert(
                            ("z", e.id),
                            "med",
                            f"Unusually large {e.channel.lower()} purchase (${e.amount:,.2f})",
                            f"Robust z-score {s.robust_z:.1f}, far above the owner's normal range.",
                        )
                    )
                elif s.lof_flagged:
                    main = fraud.describe(fraud.explain(e.amount, e.hour, e.channel == "Online")[0])
                    found.append(
                        Alert(
                            ("lof", e.id),
                            "med",
                            f"Unusual purchase pattern (${e.amount:,.2f} at {e.hour}:00)",
                            "The model rates this amount, time and channel as unlike the owner's "
                            f"history. Main factor: {main}.",
                        )
                    )
        for a in found:
            if a.key not in self._alert_keys:
                self._alert_keys.add(a.key)
                a.t = self.clock()
                self.alerts.insert(0, a)
                # also in the ledger, so the merchant risk report counts it
                self.db.add_alert(a.key[1], a.sev, a.title)
        del self.alerts[MAX_ALERTS:]

    # ------------------------------------------------------------------ what the page shows
    def stats(self) -> dict:
        s = self.db.stats()
        return {
            "attempts": s["attempts"],
            "approved": s["approved"],
            "blocked": s["blocked"],
            "alerts": len(self.alerts),
            "volume": float(s["approved_volume"]),
        }

    def reports(self) -> dict[str, list[dict]]:
        """The analytics SQL in queries/, run on this visitor's ledger."""
        return {name: self.db.report(name) for name in REPORTS}

    def state(self) -> dict:
        self.expire_pending()
        now = self.clock()
        return {
            "unlock_left": max(0.0, round(self.unlocked_until - now, 2)),
            "bio_lock_left": max(0.0, round(self.bio_locked_until - now, 2)),
            "online_block_left": max(0.0, round(self.online_blocked_until - now, 2)),
            "cvv": self.cvv_now(),
            "cvv_left": CVV_STEP_SECONDS - int(now) % CVV_STEP_SECONDS,
            "pending": (
                {"amount": self.pending.amount, "left": round(self.pending.expires - now, 1)}
                if self.pending
                else None
            ),
            "stats": self.stats(),
            "ledger": [e.public() for e in reversed(self.ledger)],
            "alerts": [asdict(a) for a in self.alerts],
            "done": sorted(self.done),
        }


class SessionStore:
    """Labs kept in memory, one per browser. Idle labs are dropped after ``ttl`` seconds."""

    def __init__(self, ttl: float = 2 * 3600, max_sessions: int = 5000):
        self.ttl, self.max = ttl, max_sessions
        self._labs: dict[str, tuple[CardLab, float]] = {}
        self._lock = threading.Lock()

    def get(self, sid: str | None) -> tuple[str, CardLab]:
        now = time.time()
        with self._lock:
            if sid and sid in self._labs:
                lab = self._labs[sid][0]
                self._labs[sid] = (lab, now)
                return sid, lab
            if len(self._labs) >= self.max:
                self._evict(now)
            sid = secrets.token_urlsafe(24)
            lab = CardLab()
            self._labs[sid] = (lab, now)
            return sid, lab

    def _evict(self, now: float) -> None:
        stale = [k for k, (_, seen) in self._labs.items() if now - seen > self.ttl]
        for k in stale:
            del self._labs[k]
        if len(self._labs) >= self.max:  # still full: drop the least recently used
            for k, _ in sorted(self._labs.items(), key=lambda kv: kv[1][1])[
                : len(self._labs) - self.max + 1
            ]:
                del self._labs[k]

    def __len__(self) -> int:
        return len(self._labs)
