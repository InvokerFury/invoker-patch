-- A host is known by the id in its certificate. Cloned machines share their
-- machine-id, and enrolling used to take a second machine for the first one.
-- See docs/deployment/agent.md#identity.
DROP INDEX agents_machine_id_uq;
CREATE INDEX agents_machine_id_idx ON agents (tenant_id, machine_id);

ALTER TABLE agents
    -- Of the (virtual) machine, as its firmware says; cloned ones can share it.
    ADD COLUMN vm_uuid UUID,
    -- Shared values that a person found to be fine, such as
    -- 'machine_id:0123...': no warning for these.
    ADD COLUMN identity_accepted TEXT[] NOT NULL DEFAULT '{}',
    -- Copies that last tried before this are no longer shown as a conflict.
    ADD COLUMN identity_reviewed_at TIMESTAMPTZ,
    -- To find hosts with the same name. Row level security keeps an index on
    -- lower(hostname) from being used.
    ADD COLUMN hostname_key TEXT NOT NULL GENERATED ALWAYS AS (lower(hostname)) STORED;
CREATE INDEX agents_hostname_key_idx ON agents (tenant_id, hostname_key);
CREATE INDEX agents_vm_uuid_idx ON agents (tenant_id, vm_uuid) WHERE vm_uuid IS NOT NULL;

-- The running systems that used the identity of a host. Only one may at a
-- time: a second one holds a copy of the certificate.
CREATE TABLE agent_instances (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id      UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    boot_id       UUID NOT NULL,
    machine_id    CHAR(32) NOT NULL,
    vm_uuid       UUID,
    hostname      TEXT,
    -- Containers on one machine share the boot id and have no vm_uuid: there
    -- the host name is part of what tells them apart. Otherwise empty.
    name_key      TEXT NOT NULL DEFAULT '',
    client_ip     TEXT,
    -- With which it tried last. Once that is replaced, it cannot be the host.
    certificate_serial TEXT,
    -- former: an earlier boot; separated: this machine has its own host now.
    state         TEXT NOT NULL CHECK (state IN ('current', 'former', 'refused', 'separated')),
    -- It was there at the same time as the right one, or a person decided.
    confirmed     BOOLEAN NOT NULL DEFAULT FALSE,
    refused_at    TIMESTAMPTZ,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, boot_id, machine_id, name_key)
);
CREATE UNIQUE INDEX agent_instances_current_idx ON agent_instances (agent_id) WHERE state = 'current';
CREATE INDEX agent_instances_refused_idx ON agent_instances (agent_id) WHERE state = 'refused';

-- Changes of what a host says about itself.
CREATE TABLE agent_identity_history (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    field       TEXT NOT NULL CHECK (field IN ('hostname', 'machine_id', 'vm_uuid', 'mac_addresses', 'certificate')),
    old_value   TEXT,
    new_value   TEXT
);
CREATE INDEX agent_identity_history_agent_idx ON agent_identity_history (agent_id, observed_at DESC);
CREATE INDEX agent_identity_history_brin ON agent_identity_history USING brin (observed_at);

-- A token that gives a machine the identity of this host again.
ALTER TABLE enrollment_tokens ADD COLUMN agent_id UUID REFERENCES agents(id) ON DELETE CASCADE,
    ADD CONSTRAINT enrollment_tokens_one_host CHECK (agent_id IS NULL OR max_uses = 1);
CREATE INDEX enrollment_tokens_agent_idx ON enrollment_tokens (agent_id) WHERE agent_id IS NOT NULL;

ALTER TABLE agent_instances ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON agent_instances USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = agent_instances.agent_id));
ALTER TABLE agent_identity_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON agent_identity_history USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = agent_identity_history.agent_id));
DROP POLICY named_rows ON enrollment_tokens;
CREATE POLICY named_rows ON enrollment_tokens AS RESTRICTIVE USING (true) WITH CHECK (
    (created_by IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = enrollment_tokens.created_by))
    AND (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = enrollment_tokens.agent_id)));

SELECT invoker_grant_tenant_role();
