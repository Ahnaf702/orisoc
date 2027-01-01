-- Version 0.7: who wrote a record of the audit log, and its number, so that a record that is missing shows.
-- Version 0.6 writes records without them, and they count as not numbered. `ts` stays the time at which the
-- database received the record, and `happened_at` is the time of the program that wrote it.
ALTER TABLE ${APP_DB}.audit_log
    ADD COLUMN IF NOT EXISTS happened_at DateTime64(3, 'UTC') DEFAULT ts,
    ADD COLUMN IF NOT EXISTS writer      LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS number      UInt64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS session     String DEFAULT '',
    ADD COLUMN IF NOT EXISTS reason      String DEFAULT '',
    ADD COLUMN IF NOT EXISTS policy      LowCardinality(String) DEFAULT '';
