-- Runbooks that turn off a failed service. See docs/operations/runbooks.md.

ALTER TABLE agents
    -- Older agents do not know this step and are not given it.
    ADD COLUMN turns_off_services BOOLEAN NOT NULL DEFAULT FALSE;
