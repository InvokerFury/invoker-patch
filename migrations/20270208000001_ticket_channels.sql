-- Jira and ServiceNow as notification channels: an alert opens a ticket, and
-- what follows for the same problem is added to it.
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
    CHECK (kind IN ('telegram', 'email', 'slack', 'teams', 'discord', 'ntfy', 'webhook', 'jira',
                    'servicenow'));

-- The latest ticket of each problem or patch job.
CREATE TABLE notification_tickets (
    channel_id  UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    -- `job:<id>`, or the problem.
    subject     TEXT NOT NULL CHECK (length(subject) <= 400),
    -- Where it was opened: a ticket of another server is not used again.
    server      TEXT NOT NULL,
    -- What the API of the ticket system needs to find it.
    reference   TEXT NOT NULL CHECK (length(reference) <= 200),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (channel_id, subject)
);

-- The ticket that a delivery opened or added to.
ALTER TABLE notification_deliveries
    ADD COLUMN ticket_label TEXT CHECK (length(ticket_label) <= 200),
    ADD COLUMN ticket_url   TEXT CHECK (length(ticket_url) <= 3000);
