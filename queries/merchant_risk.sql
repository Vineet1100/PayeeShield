-- Merchants ranked by the share of attempts that were declined or raised a fraud alert.
WITH attempts AS (
    SELECT
        t.merchant_id,
        t.approved,
        EXISTS (SELECT 1 FROM alerts a WHERE a.transaction_id = t.id) AS alerted
    FROM transactions t
)
SELECT
    merchant_id,
    COUNT(*) AS attempts,
    COUNT(*) - SUM(approved) AS declined,
    SUM(alerted) AS alerted,
    ROUND(100.0 * SUM(approved = 0 OR alerted) / COUNT(*), 1) AS risk_pct
FROM attempts
GROUP BY merchant_id
ORDER BY risk_pct DESC, attempts DESC, merchant_id;
