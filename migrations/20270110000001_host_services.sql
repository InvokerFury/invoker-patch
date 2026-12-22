-- Running and failed systemd services of each host, replaced by every
-- inventory report. Current state only: there is no history to retain.
CREATE TABLE host_services (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL CHECK (state IN ('running', 'failed')),
    -- When this state was first reported.
    since       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, name)
);

-- NULL until an agent that supports it reports, and on hosts without systemd.
ALTER TABLE agents ADD COLUMN services_reported_at TIMESTAMPTZ;
