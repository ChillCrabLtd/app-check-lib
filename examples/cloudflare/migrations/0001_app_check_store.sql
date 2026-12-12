-- The app check store (src/store.ts): one row per key. `expires_at` is unix milliseconds,
-- NULL for no expiry. Reads skip expired rows; the cron trigger deletes them.
CREATE TABLE app_check_store (
  key TEXT PRIMARY KEY NOT NULL,
  value TEXT NOT NULL,
  expires_at INTEGER
);

CREATE INDEX app_check_store_expires_at ON app_check_store (expires_at) WHERE expires_at IS NOT NULL;
