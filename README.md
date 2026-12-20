# PayeeShield

**Someone copies your card number and CVV off a receipt. With PayeeShield, those details stop working two minutes later.**

PayeeShield is a prototype of a payment card that only works for its owner, plus the bank-side fraud monitoring behind it. The chip stays locked until your fingerprint matches, the CVV on the card is a code that changes every two minutes, and the bank watches every attempt for cloned cards, card testing and spending that does not look like you.

I wanted to see how biometric cards, dynamic CVVs, step-up approval and transaction monitoring fit together, so I built all three sides (card, merchant and bank) into one app you can click through and try to break.

> **Prototype for demonstration only.** This is not a real card, bank or payment service, no real money moves, and it must not be used to process real payments or store real card data. Don't enter a real card number, password or personal details into the demo.

**Live demo: https://biometric-card-lab.onrender.com**

[![Demo: paying in store and online, a cloned card, a replay attack, the fraud model and the bank server](docs/demo.gif)](docs/demo.mp4)

*33-second walkthrough of the live demo. Click it for the full-quality video with sound.*

It runs on Render's free plan, so if nobody has visited for 15 minutes the first load takes about a minute while the server wakes up.

## The idea in 30 seconds

A thief has three ways to use your card. PayeeShield blocks each one:

1. **They steal the card.** It won't tap. The chip stays off until your fingerprint unlocks it.
2. **They copy the number and CVV.** The CVV is a code on a tiny screen that changes every 2 minutes, so the copy stops working.
3. **They try anyway.** The bank sees every attempt, notices it doesn't look like you, and raises an alert.

That's the whole concept. Everything below is how each step is built.

## At a glance

| | |
|---|---|
| **Field** | FinTech, payments security, fraud analytics |
| **Languages** | Python, SQL, JavaScript, HTML and CSS |
| **Web** | Flask (live demo), Streamlit (local app), FastAPI with Pydantic and Uvicorn (bank API), Gunicorn |
| **Data and ML** | pandas, NumPy, scikit-learn (Local Outlier Factor, Isolation Forest), Plotly, SQLite |
| **Security** | pyotp (RFC 6238 TOTP), signed requests and webhooks with httpx, Touch ID through passkeys on macOS |
| **AI agents** | MCP server so AI agents can call the bank's fraud tools |
| **Testing and CI** | pytest, GitHub Actions security workflow, Dependabot |
| **Hosting** | Render |

## Inside the live demo

The demo is a Flask app (`web/`) with a page for each mission (pay in store at a terminal in one of four cities, pay online, attack the card, fraud AI), plus a home page that tracks your progress, three bank server pages under the same headline numbers (the log and alerts, charts, and SQL reports), and a how-it-works page. Every rule runs in Python on the server: the fingerprint unlock window, the TOTP codes, the approvals, the attacks, the fraud monitor and the scikit-learn model. Each visitor gets their own card and bank, kept for 2 hours, with payments stored in their own in-memory SQLite ledger. The bank server page runs the analytics SQL from `queries/` on that ledger (data quality checks first, then approval rate by channel and by minute, blocked attempts by reason, volume by hour, merchant risk, undelivered webhooks) and charts the approval rate over time, blocked attempts by reason and fraud alerts by severity, drawn as server-rendered SVG and HTML so the strict Content Security Policy needs no chart script. Every payment result is also sent to the merchant as a signed webhook, checked on the merchant's side by the same `Receiver` the bank API's merchants use, and the payment log shows how each delivery went: the Plateau Cafe endpoint in Montreal is busy and turns away each first attempt, so its webhooks arrive on the retry, and the Harbour Books endpoint in Vancouver is offline, so its webhooks are dead-lettered and show up in the `webhook_dead_letters` report. The page itself only draws the card, runs the hold-to-scan animation and asks the server what happened. On a Mac it asks for your real fingerprint through Touch ID (using a passkey) and sends purchase approvals as a notification on your laptop. On devices without Touch ID the sensor is simulated.

## What it does

**In store.** The card's chip stays locked until a fingerprint matches, then unlocks for 15 seconds. Tapping outside that window gets declined. On a Mac it uses the real Touch ID sensor; anywhere else the scan is simulated.

**Online.** The CVV on the card's e-ink screen is a TOTP code (RFC 6238) that changes every 2 minutes. The card and bank share a secret and each compute the code from the current time, so stolen card details stop working once the window moves on. If the CVV is valid, the bank still asks the cardholder to approve the purchase (a macOS alert, confirmed with Touch ID). The bank also refuses reused codes and blocks online payments after 3 wrong CVVs.

**Fraud monitoring.** Every attempt goes into a log, and after each one the bank looks for patterns:

- 3+ blocked attempts in the same channel within 5 minutes (pandas `groupby` + time-based `rolling`)
- an expired CVV being used, which suggests leaked card data
- a purchase the cardholder denied
- impossible travel: two in-store payments in different cities closer together than a 900 km/h flight allows (haversine distance between the merchants' cities, `bank/geo.py`), which points to a cloned card. The bank API checks every in-store payment, and in the live demo the pay-in-store mission lets you pick the terminal's city (Toronto, Montreal, Calgary or Vancouver) to trigger it
- merchant risk: an approved purchase at a merchant where at least half of 5+ past attempts were declined or raised an alert (a likely card-testing front), or a first purchase of $500 or more at a merchant the card has never paid (`bank/merchants.py`). The bank API and the live demo both check it; in the pay-in-store mission, spend $500 at a store the card hasn't used to see it
- amounts far outside normal spending, using a robust z-score (median/MAD with NumPy)
- unusual combinations of amount, time of day and channel, using a scikit-learn Local Outlier Factor model trained on spending history

Each pattern alert also says what drove it. `bank/fraud.py` resets the amount, the hour and the channel in turn to the cardholder's typical value and measures how far the LOF score falls, so the 3 AM lunch reads "main factor: time 03:00 (usually 14:00)" instead of just "unusual". The fraud AI mission shows the same breakdown as bars for every purchase you try, and the bank API and MCP server return it as `drivers`.

New alerts show up in the app and as a macOS notification. There's also a Plotly chart of each purchase against the spending history.

On the model: I started with Isolation Forest, but on five out-of-pattern test purchases it caught 2 and LOF caught all 5. The history has no night-time purchases, and tree splits only cover the range seen in training, so the forest couldn't tell that 3 AM was unusual.

### Model evaluation

To check that choice on more than five purchases, `bank/evaluation.py` builds a labelled test set: 1,000 normal purchases drawn from the same distribution as the history (with a different seed) plus 50 of each fraud pattern: large amounts (8 to 25 times normal), normal amounts at night (midnight to 5 AM), card testing ($0.50 to $3 online) and large amounts at night. Each detector is trained on the same 400-purchase history and scored on the whole set:

```bash
python -m bank.evaluation
```

| Detector | Precision | Recall | False-positive rate | Recall: large amount | Recall: night-time | Recall: card testing | Recall: large at night |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Robust z-score | 99% | 45% | 0.1% | 90% | 0% | 0% | 90% |
| Local Outlier Factor | 94% | 94% | 1.1% | 94% | 80% | 100% | 100% |
| Isolation Forest | 95% | 78% | 0.9% | 96% | 16% | 100% | 100% |
| Bank (z-score or LOF) | 94% | 94% | 1.1% | 94% | 80% | 100% | 100% |

What it shows:

- The robust z-score almost never raises a false alarm, but it only looks at the amount, so it misses every night-time and card-testing purchase.
- Isolation Forest misses most night-time fraud, for the reason above.
- LOF catches 94% of the fraud while flagging about 1 in 100 good purchases, close to the 1% contamination it was set to.
- On this set the z-score adds nothing on top of LOF, but it stays in the bank because it gives an analyst a plain reason ("amount far outside normal spending").

Precision here is measured with 1 fraud in every 6 purchases. Real fraud is far rarer, so with the same 1.1% false-positive rate most alerts on real traffic would be false alarms.

### Threshold A/B test

Lowering the alert threshold catches more fraud but flags more good customers. `bank/ab_test.py` measures that trade-off: the bank's current LOF threshold (A) and a more sensitive one (B) score the same new traffic, 5,000 normal purchases plus 50 of each fraud pattern. Because both variants see the same purchases, the difference is tested with an exact McNemar test, which compares only the purchases where A and B disagree. The last column scales the results to a realistic 1 fraud in 1,000 purchases.

```bash
python -m bank.ab_test
```

| Variant | Fraud caught | Good customers flagged | False alarms per fraud caught at 1 in 1,000 |
| --- | --- | --- | --- |
| A: current (LOF > 1.83) | 188 of 200 (94.0%) | 62 of 5,000 (1.24%) | 13.2 |
| B: sensitive (LOF > 1.50) | 199 of 200 (99.5%) | 232 of 5,000 (4.64%) | 46.6 |

McNemar exact test, A against B on the same purchases:

- Fraud caught: 0 flagged only by A, 11 only by B, p = 0.00098
- Good customers flagged: 0 flagged only by A, 170 only by B, p = 1.3e-51

Both differences are significant. B catches 11 more frauds out of 200, but flags 170 more good customers, so each fraud caught would cost about 47 false alarms instead of 13. The bank keeps threshold A: at real fraud rates, most of B's extra alerts would land on good customers and take up analyst time.

## Running it

Needs Python 3.10+.

```bash
git clone https://github.com/Vineet1100/PayeeShield.git
cd PayeeShield
pip install -r requirements.txt
streamlit run app.py
```

Then open http://localhost:8501 in your browser (Streamlit usually opens it for you).

The app is split into pages in the sidebar: Overview (live stats and a checklist of things to try), Pay in store, Pay online, Fraud alerts (alerts and the spending chart), Transaction log (filters and CSV download) and How it works. The sidebar menu shows how many alerts and payments there are, and the settings stay underneath it on every page.

Some things to try:

- tap the card without scanning, then scan and tap again
- pay online with "Use my card" and approve the request
- pay with "Use leaked data" to trigger the stolen-data alert
- tap the locked card three times in a row
- set "Purchase time" to 3 AM in the sidebar and make a normal purchase

## Bank API and MCP server

The app keeps everything in one process. `bank/` splits the bank out into a real HTTP service, the way it would run in production, and `mcp_server/` lets AI agents use its fraud tools.

**Bank API** (FastAPI). Terminals, checkouts and the cardholder's device each sign their requests with their own key, and each can only call the endpoints its job needs. In-store payments need a cryptogram that the card only produces after a fingerprint match. Online payments need the current CVV plus the cardholder's approval. Merchants only get generic response codes; the detailed reasons go to a tokenized audit log.

```bash
pip install -r requirements-bank.txt
python -m bank.keys > .env          # fresh random keys, never committed
set -a; source .env; set +a
python -m bank                      # listens on 127.0.0.1:8080
```

**Ledger and analytics SQL.** The bank keeps every payment attempt and fraud alert in a SQLite database (`ledger.db`, owner-only, set with `BANK_LEDGER_DB`). Amounts are stored as integer cents and every query is parameterized. `queries/` has the analytics as plain SQL you can run against it:

```bash
sqlite3 -header -column ledger.db < queries/data_quality.sql       # rows that break a ledger rule
sqlite3 -header -column ledger.db < queries/approval_rate_by_channel.sql
sqlite3 -header -column ledger.db < queries/approval_rate_by_minute.sql   # with a running rate (window function)
sqlite3 -header -column ledger.db < queries/blocked_by_reason.sql
sqlite3 -header -column ledger.db < queries/hourly_volume.sql
sqlite3 -header -column ledger.db < queries/merchant_risk.sql        # share of attempts declined or alerted, per merchant
sqlite3 -header -column ledger.db < queries/webhook_dead_letters.sql # merchant webhooks that failed every retry
```

`data_quality.sql` is the one to read first: it lists, for each rule, the transactions that break it, so a bad row is caught before it skews the other reports. It checks for amounts that aren't positive, timestamps earlier than the row before or in the future, payments both approved and security-blocked, and the same card, merchant, channel and amount approved twice within a minute (a possible double charge). The schema's `CHECK` constraints already refuse most impossible rows; these rules cover what a single-row check can't see, or rows imported with the checks switched off.

The same reports are served as JSON from `GET /v1/reports/{name}` (for example `/v1/reports/hourly_volume`) to clients with the `stats:read` scope. Only the names of files in `queries/` are accepted, so a caller can't send SQL.

`POST /v1/fraud/score` returns the verdict, the reason, the robust z-score and `drivers`: how much the amount, hour and channel each raised the pattern score, largest first. Fraud alerts from the pattern model name the main factor in their title.

**Key rotation.** Each client can have several active keys, each with its own id, and says which one signed a request in the `X-Key-Id` header. To rotate a key without downtime, add a new id next to the old one in `BANK_CLIENTS` (for example `"keys": {"2026-11": "<old>", "2026-12": "<new>"}`), move the client over to the new id, then remove the old one; from then on, requests signed with it are refused and the audit log records `unknown key id`. `python -m bank.keys` names keys by month, and a plain `"secret"` still works as the key id `default`.

**Signed webhooks.** When a payment is final, the bank posts the result to the merchant that started it, if that merchant has a `webhook_url` in `BANK_CLIENTS` (HTTPS only). The event carries only the merchant, channel, amount and generic response code, never the card or the decline reason. It is sent after the response, so a slow merchant endpoint can't hold up a payment. The `X-Webhook-Signature: t=<timestamp>,kid=<key id>,v1=<hex>` header is an HMAC-SHA256 of the timestamp and the exact body, made with a per-merchant `webhook_secret` that is separate from the merchant's API key. On the merchant's side, `bank.webhooks.Receiver` looks up the secret by `kid`, checks the signature, refuses anything older than 5 minutes and refuses an event id it has already seen. A failed delivery is retried after 1, 2 and 4 seconds (exponential backoff), with the same event id each time so the receiver drops any repeat it already got. An event that still fails after four attempts goes to a dead-letter table in the ledger, with the last error, and the `webhook_dead_letters` report lists them for follow-up. Every delivery, how many attempts it took and whether it succeeded goes to the audit log. To rotate a webhook secret, the merchant adds the new key id to its `Receiver` next to the old one, the bank switches the merchant's `webhook_key_id` and `webhook_secret` to it, and once events signed with the old key are no longer in flight the merchant drops it; anything still signed with it is then refused as `unknown key id`. The live demo shows this flow for every payment, with no waiting between retries.

**MCP server.** Gives an AI agent four read-only tools: `score_transaction`, `list_fraud_alerts`, `get_payment_stats` and `get_ledger_report` (the reports above). It can't move money or see card numbers, and its credentials can't reach the payment endpoints even if the server is compromised. Add it to an MCP client (for example Claude Desktop) like this:

```json
{
  "mcpServers": {
    "card-fraud": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "env": {
        "PYTHONPATH": "/path/to/PayeeShield",
        "MCP_BANK_URL": "http://127.0.0.1:8080",
        "MCP_CLIENT_ID": "fraud-agent",
        "MCP_KEY_ID": "<from your .env>",
        "MCP_CLIENT_SECRET": "<from your .env>"
      }
    }
  }
}
```

## Security

[SYSTEM_DESIGN.md](SYSTEM_DESIGN.md) has the architecture, the payment flows, a STRIDE threat model and the control that stops each threat. Each control has a test that tries the attack:

```bash
pip install -r requirements-bank.txt pytest
pytest
```

On every push, GitHub Actions runs the tests, black and ruff (formatting and lint, settings in `pyproject.toml`), Bandit (insecure code), pip-audit (vulnerable dependencies) and gitleaks (leaked secrets in the full history). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Hosting the demo

Run the Flask version on your computer. In Terminal:

```bash
cd ~/PayeeShield          # go into the project folder first
python3 -m pip install -r requirements-web.txt   # installs Flask and the other packages (first time only)
python3 -m web                               # starts the app
```

When it prints `Biometric card lab running at http://127.0.0.1:8000`, open http://127.0.0.1:8000 in your browser. Press Ctrl+C in Terminal to stop it.

If something goes wrong:

| What you see | Why | Fix |
| --- | --- | --- |
| `No module named flask` (or `pyotp`, `sklearn`, `numpy`) | The packages aren't installed for the Python you're using | Run the `python3 -m pip install -r requirements-web.txt` line again, then `python3 -m web` |
| `No module named web` | Terminal isn't in the project folder | Run `cd ~/PayeeShield` first |
| "Access to 127.0.0.1 was denied" (HTTP 403) | You opened port 5000, which macOS uses for AirPlay Receiver | Open http://127.0.0.1:8000 instead |
| `Address already in use` | The app (or something else) is already running on port 8000 | Stop the other one with Ctrl+C, or run `PORT=8001 python3 -m web` and open port 8001 |

It is hosted on [Render](https://render.com) from `render.yaml`, at https://biometric-card-lab.onrender.com. To set it up again from scratch:

1. Sign in to Render, click **New**, then **Blueprint**.
2. Paste `https://github.com/Vineet1100/PayeeShield` under **Public Git Repository** and click **Continue**, then **Deploy Blueprint**. Render reads `render.yaml` and sets everything up, including a random `SECRET_KEY`.

To publish new changes after pushing to GitHub, open the service in Render and click **Manual Deploy**, then **Deploy latest commit**. To have every push deploy by itself instead, connect your GitHub account in Render (**Account settings**, then **Git providers**).

On the free plan the app goes to sleep after 15 minutes without visitors, so the first visit after that takes about a minute to load. It must run as one worker process (as `render.yaml` does), because each visitor's card and bank live in that process's memory.

## Project structure

```
app.py, style.css        Streamlit app (card, merchants, bank in one process)
web/                     Flask demo: pages, JSON API and per-visitor card and bank
render.yaml              Render hosting setup
bank/                    bank API: signing, authorization, fraud monitor, SQLite ledger, audit log,
                         signed merchant webhooks,
                         detector evaluation (python -m bank.evaluation),
                         threshold A/B test (python -m bank.ab_test)
queries/                 analytics SQL over the ledger
mcp_server/              read-only MCP server for AI agents
tests/                   attack and payment-flow tests
SYSTEM_DESIGN.md         architecture and threat model
```

## Disclaimer

This is a student prototype built to demonstrate card-security and fraud-detection ideas. It is not a real card, bank or payment service, and it is not affiliated with any bank or card network; "NOVA BANK", the cardholder and the card number are fictional (4111 1111 1111 1111 is a standard test number). It must not be used to process real payments, store real card data or collect anyone's personal information. The software is provided "as is", without warranty of any kind, as set out in the [MIT License](LICENSE). If you build on it, you are responsible for how you use it.

The live demo is hardened for a public demo: every page shows a prototype banner and is hidden from search engines, real card numbers are refused, each visitor's data stays in memory for 2 hours and is never written to disk, requests are rate limited, and the server sends a strict Content Security Policy and other security headers.

## Limitations

It's a prototype, so a few things are simplified:

- keys come from environment variables; a real bank keeps them in an HSM or KMS
- in-store cryptograms use one HMAC key instead of EMV keys derived per card
- the device signs approvals with a shared key instead of a verified passkey signature
- the spending history is generated with NumPy, not real transaction data
- in the Flask demo, the browser reports whether Touch ID matched; a real bank would verify the passkey signature on the server
- in the Streamlit app, decline reasons are detailed on purpose; the bank API only gives merchants generic codes

SYSTEM_DESIGN.md lists everything a production deployment would add.

## License

MIT
