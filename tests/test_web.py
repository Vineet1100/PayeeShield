"""The Flask card lab: pages, the JSON API, and the card and bank rules behind it."""

import pytest

from web import create_app
from web.lab import CardLab, SessionStore


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def client():
    app = create_app({"TESTING": True, "SECRET_KEY": "test"})
    return app.test_client()


@pytest.fixture
def lab():
    return CardLab(clock=Clock())


# ------------------------------------------------------------------ pages
@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/mission/store",
        "/mission/online",
        "/mission/attack",
        "/mission/fraud-ai",
        "/bank",
        "/bank/charts",
        "/bank/reports",
        "/how",
    ],
)
def test_every_page_renders(client, path):
    r = client.get(path)
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "BIOMETRIC CARD LAB" in html and 'aria-current="page"' in html
    assert "lab.js" in html and "lab.css" in html


def test_short_links_redirect(client):
    r = client.get("/fraud-ai")
    assert r.status_code == 302 and r.headers["Location"].endswith("/mission/fraud-ai")


def test_unknown_pages(client):
    assert client.get("/mission/nope").status_code == 404
    assert client.get("/nothing").status_code == 404
    assert client.get("/api/nothing").get_json() == {"error": "not found"}


def test_static_files_and_health(client):
    assert client.get("/static/lab.js").status_code == 200
    assert client.get("/static/lab.css").status_code == 200
    assert client.get("/healthz").get_json() == {"ok": True}


def test_security_headers_and_cookie(client):
    r = client.get("/")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_api_only_accepts_json(client):
    assert client.post("/api/tap", data={"amount": "5"}).status_code == 415


@pytest.mark.parametrize(
    "body",
    [
        {"amount": -1, "hour": 12},
        {"amount": 0.001, "hour": 12},
        {"amount": "x", "hour": 12},
        {"amount": 5, "hour": 24},
    ],
)
def test_bad_input_is_rejected(client, body):
    assert client.post("/api/tap", json=body).status_code == 400


# ------------------------------------------------------------------ a whole visit through the API
def test_full_visit_through_the_api(client):
    st = client.get("/api/state").get_json()
    assert len(st["cvv"]) == 3 and st["stats"]["attempts"] == 0

    # mission 01: locked tap, scan, tap
    assert (
        client.post("/api/tap", json={"amount": 42.5, "hour": 12}).get_json()["entry"]["ok"]
        is False
    )
    assert (
        client.post("/api/scan", json={"finger": "owner"}).get_json()["result"]["result"] == "match"
    )
    r = client.post("/api/tap", json={"amount": 42.5, "hour": 12}).get_json()
    assert r["entry"]["ok"] is True and 1 in r["state"]["done"]

    # mission 02: pay with the card's current code, then approve
    cvv = client.get("/api/state").get_json()["cvv"]
    r = client.post(
        "/api/pay", json={"pan": "4111 1111 1111 1111", "cvv": cvv, "amount": 249.99, "hour": 12}
    ).get_json()
    assert r["status"] == "pending" and r["state"]["pending"]["amount"] == 249.99
    r = client.post("/api/approve", json={"decision": "approve"}).get_json()
    assert r["entry"]["ok"] is True and 2 in r["state"]["done"]
    # the same code can't be used twice
    r = client.post(
        "/api/pay", json={"pan": "4111111111111111", "cvv": cvv, "amount": 10, "hour": 12}
    ).get_json()
    assert r["status"] == "declined" and "already used" in r["entry"]["reason"]

    # mission 03: attacks raise alerts
    r = client.post("/api/attack/replay", json={"hour": 12}).get_json()
    assert r["status"] == "declined" and r["stale"] is True
    r = client.post("/api/attack/testing", json={"hour": 12}).get_json()
    assert [e["ok"] for e in r["entries"]] == [False, False, False]
    titles = [a["title"] for a in r["state"]["alerts"]]
    assert any("Stolen card data" in t for t in titles) and any(
        "3 blocked in-store" in t for t in titles
    )

    # mission 04: the 3 AM lunch is caught by the model
    j = client.post(
        "/api/judge", json={"amount": 42.5, "at_hour": 3, "online": False, "preset": True}
    ).get_json()
    assert j["flagged"] and j["pattern"] and not j["outlier"] and 4 in j["done"]
    assert j["drivers"][0]["text"] == "time 03:00 (usually 14:00)"

    # the pages show what happened
    assert "4 of 4 missions complete" in client.get("/").get_data(as_text=True)
    bank = client.get("/bank").get_data(as_text=True)
    assert "CVV expired" in bank and "Stolen card data used online" in bank


def test_each_browser_gets_its_own_lab():
    app = create_app({"TESTING": True, "SECRET_KEY": "test"})
    a, b = app.test_client(), app.test_client()
    a.post("/api/tap", json={"amount": 5, "hour": 12})
    assert a.get("/api/state").get_json()["stats"]["attempts"] == 1
    assert b.get("/api/state").get_json()["stats"]["attempts"] == 0


def test_history_endpoint(client):
    h = client.get("/api/history").get_json()
    assert len(h) == 400 and {"amount", "hour", "online"} <= set(h[0])


# ------------------------------------------------------------------ the rules, with a controllable clock
def test_unlock_window_expires(lab):
    lab.scan(True)
    lab.clock.t += 14
    assert lab.tap(10, 12).ok
    lab.clock.t += 2
    assert not lab.tap(10, 12).ok


def test_paying_in_two_far_cities_flags_impossible_travel(lab):
    lab.scan(True)
    assert lab.tap(20, 12, "corner-market").ok
    lab.clock.t += 600
    lab.scan(True)
    e = lab.tap(30, 12, "harbour-books")
    assert e.ok and e.merchant == "harbour-books"
    travel = [a for a in lab.alerts if a.key == ("travel", e.id)]
    assert len(travel) == 1 and travel[0].sev == "high"
    assert travel[0].title == "Impossible travel: Toronto to Vancouver, 3,359 km in 10 min"


def test_same_city_or_slow_trips_raise_no_travel_alert(lab):
    for merchant, wait in [
        ("corner-market", 0),
        ("corner-market", 60),
        ("harbour-books", 6 * 3600),
    ]:
        lab.clock.t += wait
        lab.scan(True)
        assert lab.tap(20, 12, merchant).ok
    lab.clock.t += 60
    assert not lab.tap(20, 12, "plateau-cafe").ok  # declined taps aren't a journey
    assert not any(a.key[0] == "travel" for a in lab.alerts)


def test_tap_api_takes_a_known_terminal_only(client):
    client.post("/api/scan", json={"finger": "owner"})
    r = client.post("/api/tap", json={"amount": 5, "hour": 12, "merchant": "plateau-cafe"})
    assert r.get_json()["entry"]["merchant"] == "plateau-cafe"
    for bad in ["northwind-electronics", "<script>", 7, ["corner-market"]]:
        assert client.post("/api/tap", json={"amount": 5, "merchant": bad}).status_code == 400
    html = client.get("/mission/store").get_data(as_text=True)
    assert '<option value="harbour-books">Harbour Books, Vancouver</option>' in html


def merchant_alerts(lab):
    return [a for a in lab.alerts if a.key[0] == "merchant"]


def test_large_first_purchase_at_a_new_store_raises_a_merchant_alert(lab):
    lab.scan(True)
    e = lab.tap(600, 12, "plateau-cafe")
    [alert] = merchant_alerts(lab)
    assert alert.key == ("merchant", e.id) and alert.sev == "med"
    assert alert.title == "First purchase at a new merchant, $600.00"
    lab.scan(True)
    lab.tap(600, 12, "plateau-cafe")  # the card has paid here now
    lab.tap(499.99, 12, "corner-market")  # under the limit
    assert len(merchant_alerts(lab)) == 1


def test_paying_where_most_attempts_failed_raises_a_merchant_alert(lab):
    for _ in range(5):
        assert not lab.tap(10, 12, "harbour-books").ok
    lab.scan(True)
    e = lab.tap(10, 12, "harbour-books")
    [alert] = merchant_alerts(lab)
    assert alert.key == ("merchant", e.id)
    assert alert.title == "High-risk merchant: 5 of 5 past attempts declined or flagged"
    rows = {r["merchant_id"]: r for r in lab.reports()["merchant_risk"]}
    assert rows["harbour-books"]["alerted"] >= 1


def test_every_result_is_sent_to_the_merchant_as_a_webhook(lab):
    assert lab.tap(5, 12).webhook == "delivered"  # declined: the chip was locked
    lab.scan(True)
    # the busy endpoint turns the first attempt away, every time
    assert lab.tap(5, 12, "plateau-cafe").webhook == "delivered on attempt 2"
    assert lab.tap(5, 12, "plateau-cafe").webhook == "delivered on attempt 2"
    assert lab.reports()["webhook_dead_letters"] == []


def test_webhooks_to_an_offline_merchant_are_dead_lettered(lab):
    lab.scan(True)
    e = lab.tap(5, 12, "harbour-books")
    assert e.webhook == "dead-lettered after 4 attempts"
    [row] = lab.reports()["webhook_dead_letters"]
    assert (row["merchant"], row["type"], row["attempts"], row["error"]) == (
        "harbour-books",
        "payment.approved",
        4,
        "ConnectError",
    )


def test_merchant_rejects_a_webhook_not_signed_with_its_secret(lab):
    lab.webhook_secrets["corner-market"] = b"x" * 32
    assert lab.tap(5, 12).webhook == "dead-lettered after 4 attempts"
    assert lab.reports()["webhook_dead_letters"][0]["error"] == "HTTP 400"


def test_three_wrong_fingers_lock_the_sensor(lab):
    assert [lab.scan(False)["result"] for _ in range(3)] == ["fail", "fail", "lockout"]
    assert lab.scan(True)["result"] == "locked"
    lab.clock.t += 31
    assert lab.scan(True)["result"] == "match"


def test_code_changes_every_two_minutes_and_old_code_is_leaked_data(lab):
    old = lab.cvv_now()
    lab.clock.t += 240
    res = lab.pay_online("4111111111111111", old, 50, 12)
    if old == lab.cvv_now():  # 1 in 1000 chance the new code matches the old one
        pytest.skip("codes collided")
    assert res["status"] == "declined" and res["stale"]


def test_three_wrong_codes_pause_online_payments(lab):
    wrong = f"{(int(lab.cvv_now()) + 1) % 1000:03d}"
    for _ in range(3):
        lab.pay_online("4111111111111111", wrong, 5, 12)
    res = lab.pay_online("4111111111111111", lab.cvv_now(), 5, 12)
    assert res["status"] == "declined" and "paused" in res["message"]
    lab.clock.t += 61
    lab.used_steps.clear()
    assert lab.pay_online("4111111111111111", lab.cvv_now(), 5, 12)["status"] == "pending"


def test_unanswered_approval_times_out(lab):
    lab.pay_online("4111111111111111", lab.cvv_now(), 80, 12)
    lab.clock.t += 61
    st = lab.state()
    assert st["pending"] is None and st["ledger"][0]["reason"] == "No answer to approval request"


def test_denied_purchase_alerts(lab):
    lab.pay_online("4111111111111111", lab.cvv_now(), 80, 12)
    lab.decide("deny")
    assert lab.alerts[0].title.startswith("Purchase rejected by the owner")


def test_large_approved_purchase_is_flagged(lab):
    lab.pay_online("4111111111111111", lab.cvv_now(), 1500, 14)
    lab.decide("approve")
    assert lab.alerts and lab.alerts[0].sev == "med" and "Unusually large" in lab.alerts[0].title


def test_pattern_alert_names_the_main_factor(lab):
    lab.scan(True)
    assert lab.tap(42.5, 3).ok
    assert "Main factor: time 03:00 (usually 14:00)." in lab.alerts[0].text


def test_session_store_evicts_least_recent():
    store = SessionStore(max_sessions=3)
    ids = [store.get(None)[0] for _ in range(3)]
    store.get(ids[0])  # touch the first so it is the most recent
    store.get(None)
    assert len(store) == 3
    assert store.get(ids[0])[0] == ids[0]
    assert store.get(ids[1])[0] != ids[1]  # the oldest unused one was dropped


def test_every_page_says_it_is_a_prototype(client):
    for path in ["/", "/mission/online", "/bank", "/how"]:
        r = client.get(path)
        html = r.get_data(as_text=True)
        assert "PROTOTYPE" in html and "not a real card, bank or payment service" in html
        assert r.headers["X-Robots-Tag"] == "noindex, nofollow"
        assert 'name="robots" content="noindex, nofollow"' in html


def test_real_card_numbers_are_refused(client):
    r = client.post(
        "/api/pay", json={"pan": "5500 0000 0000 0004", "cvv": "123", "amount": 10, "hour": 12}
    ).get_json()
    assert r["status"] == "invalid" and r["state"]["stats"]["attempts"] == 0
    assert 'id="coPan" value="4111 1111 1111 1111" autocomplete="off" readonly' in client.get(
        "/mission/online"
    ).get_data(as_text=True)


def test_security_headers_lock_the_page_down(client):
    h = client.get("/").headers
    assert (
        "script-src 'self'" in h["Content-Security-Policy"]
        and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    )
    assert "camera=()" in h["Permissions-Policy"]
    assert client.get("/api/state").headers["Cache-Control"] == "no-store"
    assert "<script>" not in client.get("/").get_data(
        as_text=True
    )  # no inline scripts for the CSP to allow


def test_one_visitor_cannot_flood_the_server():
    app = create_app({"TESTING": True, "SECRET_KEY": "test", "RATE_LIMIT": (5, 60.0)})
    c = app.test_client()
    codes = [c.post("/api/tap", json={"amount": 1, "hour": 12}).status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[5:] == [429, 429]


def test_a_visitor_log_has_a_size_limit(lab):
    from web.lab import MAX_ALERTS, MAX_LEDGER

    for _ in range(MAX_LEDGER + 50):
        lab.tap(5, 12)
    assert len(lab.ledger) == MAX_LEDGER and len(lab.alerts) <= MAX_ALERTS


def test_alerts_are_not_raised_twice_after_old_rows_are_dropped(lab):
    from web.lab import MAX_LEDGER

    lab.pay_online("4111111111111111", lab.cvv_now(), 80, 12)
    lab.decide("deny")
    for _ in range(MAX_LEDGER + 5):
        lab.tap(5, 12)
    assert sum(a.key[0] == "deny" for a in lab.alerts) == 1


def test_ledger_stores_a_token_not_the_card_number(lab):
    lab.tap(20, 12)
    rows = [dict(r) for r in lab.db.transactions()]
    assert rows[0]["card_ref"] == "tok_demo" and "4111" not in str(rows)


def test_bank_page_shows_the_sql_reports(client):
    client.post("/api/tap", json={"amount": 42.5, "hour": 9})
    client.post("/api/scan", json={"finger": "owner"})
    client.post("/api/tap", json={"amount": 10, "hour": 9})
    html = client.get("/bank/reports").get_data(as_text=True)
    assert "approval_rate_by_channel.sql" in html and "50.0%" in html
    log = client.get("/bank").get_data(as_text=True)
    assert "Chip locked: fingerprint required" in log and "$10.00" in log
    # merchant, attempts, declined, alerted, risk: one of the two taps was declined
    row = ["corner-market", "2", "1", "0", "50.0%"]
    assert '</td><td class="r">'.join(row) in html
    assert "Merchant webhook delivered" in log and "Every webhook was delivered." in html


def test_bank_page_shows_dead_lettered_webhooks(client):
    client.post("/api/scan", json={"finger": "owner"})
    client.post("/api/tap", json={"amount": 5, "hour": 12, "merchant": "harbour-books"})
    assert "Merchant webhook dead-lettered after 4 attempts" in client.get("/bank").get_data(
        as_text=True
    )
    html = client.get("/bank/reports").get_data(as_text=True)
    assert "webhook_dead_letters.sql" in html
    assert '<td class="mono">harbour-books</td><td>payment.approved</td>' in html


def test_bank_page_charts_the_metrics(client):
    client.post("/api/attack/testing", json={"hour": 12})
    client.post("/api/scan", json={"finger": "owner"})
    client.post("/api/tap", json={"amount": 10, "hour": 12})
    html = client.get("/bank/charts").get_data(as_text=True)
    assert "approval_rate_by_minute.sql" in html
    # the requests may straddle a minute boundary, so only the running rate is fixed
    assert 'aria-label="Running approval rate 25.0% after' in html
    assert "approved in this minute" in html and "<polyline" in html
    # merchant risk counts the card-testing alert: 4 attempts, 3 declined, 1 alerted
    row = ["corner-market", "4", "3", "1", "75.0%"]
    assert '</td><td class="r">'.join(row) in client.get("/bank/reports").get_data(as_text=True)
    # three locked taps fill the blocked bar and raise one high alert, no medium ones
    assert '<i style="width:100.0%">' in html
    assert 'class="high" style="width:100.0%"' in html and 'class="med" style="width:0.0%"' in html


def test_bank_server_is_split_over_three_pages(client):
    client.post("/api/attack/testing", json={"hour": 12})
    pages = {
        p: client.get(p).get_data(as_text=True) for p in ["/bank", "/bank/charts", "/bank/reports"]
    }
    assert all('href="/bank/charts"' in html for html in pages.values())
    assert 'id="log"' in pages["/bank"] and "<svg" not in pages["/bank"]
    assert "<svg" in pages["/bank/charts"] and 'id="log"' not in pages["/bank/charts"]
    assert "merchant_risk.sql" in pages["/bank/reports"] and "<svg" not in pages["/bank/reports"]
    assert '<a href="/bank/charts" aria-current="page">' in pages["/bank/charts"]
    assert client.get("/bank/other").status_code == 404


def test_bank_page_has_no_charts_before_the_first_payment(client):
    html = client.get("/bank/charts").get_data(as_text=True)
    assert "The charts appear once the ledger has a payment in it." in html
    assert "<svg" not in html


def test_bank_reports_start_with_the_data_quality_checks(client):
    client.post("/api/scan", json={"finger": "owner"})
    client.post("/api/tap", json={"amount": 10, "hour": 12})
    html = client.get("/bank/reports").get_data(as_text=True)
    assert "Data quality: all 5 checks passed" in html
    assert html.index("data_quality.sql") < html.index("approval_rate_by_channel.sql")
