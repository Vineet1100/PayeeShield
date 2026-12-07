-- Merchant webhooks that still failed after every retry, newest first, for follow-up.
SELECT
    event_id,
    client_id AS merchant,
    type,
    attempts,
    error,
    DATETIME(failed_at, 'unixepoch') AS failed_at
FROM webhook_dead_letters
ORDER BY id DESC
LIMIT 100;
