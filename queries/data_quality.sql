-- Ledger checks to read before the other reports: one row per rule, with the transactions that
-- break it. The schema already refuses most bad rows; these catch what a CHECK can't see.
WITH ordered AS (
    SELECT id, at, LAG(at) OVER (ORDER BY id) AS previous_at FROM transactions
),
failures (rule, transaction_id) AS (
    SELECT 'amount is not positive', id FROM transactions WHERE amount_cents <= 0
    UNION ALL
    SELECT 'timestamp earlier than the row before', id FROM ordered WHERE at < previous_at
    UNION ALL
    -- 5 minutes of leeway for clock drift between servers
    SELECT 'timestamp in the future', id FROM transactions
    WHERE at > CAST(strftime('%s', 'now') AS REAL) + 300
    UNION ALL
    SELECT 'approved but security-blocked', id FROM transactions
    WHERE approved = 1 AND security_block = 1
    UNION ALL
    -- same card, merchant, channel and amount approved again within a minute: a double charge?
    SELECT 'possible duplicate charge', t.id FROM transactions t
    WHERE t.approved = 1 AND EXISTS (
        SELECT 1 FROM transactions d
        WHERE d.id < t.id AND d.approved = 1 AND d.card_ref = t.card_ref
            AND d.merchant_id = t.merchant_id AND d.channel = t.channel
            AND d.amount_cents = t.amount_cents AND t.at - d.at < 60
    )
),
rules (position, rule) AS (
    VALUES
        (1, 'amount is not positive'),
        (2, 'timestamp earlier than the row before'),
        (3, 'timestamp in the future'),
        (4, 'approved but security-blocked'),
        (5, 'possible duplicate charge')
)
SELECT
    r.rule,
    COUNT(f.transaction_id) AS failing_rows,
    COALESCE(GROUP_CONCAT(f.transaction_id, ', '), '') AS transaction_ids
FROM rules r
LEFT JOIN failures f ON f.rule = r.rule
GROUP BY r.position, r.rule
ORDER BY r.position;
