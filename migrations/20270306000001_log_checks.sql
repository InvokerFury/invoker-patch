-- Service checks that look for a text in a log file. See
-- docs/operations/service-checks.md.

ALTER TABLE agents
    -- Older agents do not know this kind of check and are not given it.
    ADD COLUMN reads_logs BOOLEAN NOT NULL DEFAULT FALSE;
