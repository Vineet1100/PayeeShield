# Roadmap

One improvement at a time, top of the list first. Finished items move to **Done** with the date.

## Up next

- [ ] **Type checking and coverage in CI.** Run mypy and fail the build if test coverage drops below the current level.
- [ ] **Docker setup.** A Dockerfile and docker-compose file that start the bank API, the demo and the MCP server with one command, running as a non-root user.
- [ ] **Accessibility pass on the live demo.** Keyboard navigation, focus states, screen reader labels and colour contrast to WCAG AA.
- [ ] **Disputes and chargebacks.** Let the cardholder dispute an approved payment and track it through to a decision.

## Done

- 2026-12-11: Added a `data_quality.sql` ledger report that flags non-positive amounts, out-of-order and future timestamps, approved-but-blocked payments and possible double charges, shown first on the live demo's SQL reports page and served by the bank API and MCP server.
- 2026-12-10: Merchant webhooks now name the key id that signed them, and the merchant's receiver can hold an old and a new secret at once, so a webhook secret can be rotated without rejecting events in flight.
- 2026-12-09: Each bank API client can now have several active signing keys, picked by an `X-Key-Id` header, so a leaked or old key can be replaced without downtime and is refused once removed.
- 2026-12-08: The live demo now sends every payment result to the merchant as a signed webhook, shows in the payment log whether it was delivered, retried or dead-lettered, and lists undelivered webhooks in the bank page's SQL reports.
- 2026-12-07: Failed merchant webhooks are now retried with exponential backoff, and events that still fail go to a dead-letter table the bank reports on through a new `webhook_dead_letters.sql` report.
- 2026-12-06: The bank API now sends each final payment result to the merchant as a webhook signed with HMAC-SHA256 and a timestamp, and merchants get a receiver that rejects forged, stale and replayed events.
- 2026-12-06: Added a 33-second demo video to the README, recorded from the live demo.
- 2026-12-06: The live demo's bank server is now three simpler pages (activity, charts and SQL reports) under the same headline numbers, with the repeated blocked-attempts table removed.
- 2026-12-05: The live demo's fraud monitor now raises the bank API's high-risk and new-merchant alerts, and the pay-in-store mission shows one when you spend $500 at a store the card hasn't used.
- 2026-12-04: The bank API now flags purchases at merchants with a bad decline and alert history and large first purchases at new merchants, and a new `merchant_risk.sql` report ranks merchants on the bank page, the API and the MCP server.
- 2026-12-03: The live demo's pay-in-store mission now lets visitors pick a terminal in Toronto, Montreal, Calgary or Vancouver, and paying in two far-apart cities minutes apart raises the impossible-travel alert.
- 2026-12-02: The bank API now raises a high alert for impossible travel, when two in-store payments come from cities too far apart to reach in the time between them.
- 2026-12-01: Fraud alerts now name the feature that drove them (amount, hour or channel), measured by resetting each one to the cardholder's typical value, and the fraud AI mission, bank API and MCP tool show the full breakdown.
- 2026-11-27: The live demo's bank page now charts the approval rate over time (a new per-minute SQL report with a running rate), blocked attempts by reason and alerts by severity.
- 2026-11-26: Added a threshold A/B test that scores two fraud-alert thresholds on the same traffic and compares fraud caught and good customers flagged with an exact McNemar test.
- 2026-11-25: Added a labelled test set that compares the robust z-score, Local Outlier Factor and Isolation Forest on precision, recall and false-positive rate, with the results table in the README.
- 2026-11-24: The whole codebase now passes black and ruff, with shared settings in `pyproject.toml` and a lint job in CI.
- 2026-11-23: The live demo keeps each visitor's payments in an in-memory SQLite ledger and shows the `queries/` analytics on the bank server page.
- 2026-11-22: The bank API serves the analytics SQL as read-only `/v1/reports/{name}` JSON, and the MCP server has a matching `get_ledger_report` tool.
- 2026-11-21: The bank API now keeps transactions and alerts in a SQLite ledger with parameterized queries, plus analytics SQL in `queries/`.
- 2026-11-16: Fixed the dynamic CVV for pyotp 2.12.
- 2026-11-14: Hardened the live demo server and marked the demo as a prototype everywhere.
- 2026-11-13: Moved the live demo to Flask, hosted on Render.
- 2026-11-12: Added the secured bank API, MCP server, system design and security CI.
- 2026-11-02: Real Touch ID and laptop notifications in the browser demo.
- 2026-10-21: First version: biometric card simulator, dynamic CVV and fraud monitor.
