-- Sprint 8: host groups and environments, for filtering, reports and
-- alert routing. A host can be in several groups.

CREATE TABLE host_groups (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX host_groups_name_key ON host_groups (lower(name));

CREATE TABLE host_group_members (
    group_id  UUID NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    agent_id  UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    added_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, agent_id)
);
CREATE INDEX host_group_members_agent_idx ON host_group_members (agent_id);

-- Deployment environment, e.g. production, staging. NULL: not set.
ALTER TABLE agents
    ADD COLUMN environment TEXT CHECK (environment ~ '^[a-z][a-z0-9_-]{0,31}$');
CREATE INDEX agents_environment_idx ON agents (environment) WHERE environment IS NOT NULL;

-- Alert rules can be limited to groups and environments (empty: any).
-- Matching uses the host's groups and environment when the event is routed.
ALTER TABLE alert_rules
    ADD COLUMN group_ids    UUID[] NOT NULL DEFAULT '{}',
    ADD COLUMN environments TEXT[] NOT NULL DEFAULT '{}';
