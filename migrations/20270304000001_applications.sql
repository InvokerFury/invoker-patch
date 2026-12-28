-- Applications: the hosts, websites and domains that make up one thing that
-- people know by name. See docs/operations/applications.md.
CREATE TABLE applications (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
                 REFERENCES tenants(id),
    name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description  TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
    agent_ids    UUID[] NOT NULL DEFAULT '{}',
    check_ids    UUID[] NOT NULL DEFAULT '{}',
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (cardinality(agent_ids) + cardinality(check_ids) > 0)
);
CREATE UNIQUE INDEX applications_name_key ON applications (tenant_id, lower(name));
ALTER TABLE applications ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON applications USING (tenant_id = invoker_tenant_id());

SELECT invoker_grant_tenant_role();
