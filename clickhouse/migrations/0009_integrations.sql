-- Version 0.4. The integration of the catalog that a log source belongs to, and how a webhook is
-- signed.
ALTER TABLE ${APP_DB}.log_sources
    ADD COLUMN IF NOT EXISTS integration LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS signature   String DEFAULT '';
