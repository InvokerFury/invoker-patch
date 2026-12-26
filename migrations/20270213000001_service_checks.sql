-- Checks that hosts run all the time, and what each host found last. See
-- docs/operations/service-checks.md.

CREATE TABLE service_checks (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    -- As sent to the agent: `kind` and its fields, never a command.
    probe        JSONB NOT NULL CHECK (jsonb_typeof(probe) = 'object'),
    severity     TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    -- NULL: every group, every environment. A group that is used cannot be
    -- deleted, because the check would then run on every host.
    group_id     UUID REFERENCES host_groups(id),
    environment  TEXT CHECK (environment ~ '^[a-z][a-z0-9_-]{0,31}$'),
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    updater_name TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT service_checks_name_key UNIQUE (tenant_id, name)
);

-- The current state only; the history is in the alerts.
CREATE TABLE service_check_results (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    check_id    UUID NOT NULL REFERENCES service_checks(id) ON DELETE CASCADE,
    ok          BOOLEAN NOT NULL,
    -- Failures in a row, counted up to two.
    failures    SMALLINT NOT NULL DEFAULT 0,
    detail      TEXT,
    -- End of the certificate.
    expires_at  TIMESTAMPTZ,
    since       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, check_id)
);
CREATE INDEX service_check_results_check_idx ON service_check_results (check_id);
CREATE INDEX service_check_results_failed_idx ON service_check_results (agent_id) WHERE NOT ok;

ALTER TABLE agents
    -- Older agents do not run checks.
    ADD COLUMN runs_checks BOOLEAN NOT NULL DEFAULT FALSE,
    -- When the host last sent results, and of which run.
    ADD COLUMN checks_at TIMESTAMPTZ,
    ADD COLUMN checks_run BIGINT;

ALTER TABLE service_checks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON service_checks USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON service_checks AS RESTRICTIVE USING (true) WITH CHECK (
    group_id IS NULL OR EXISTS (SELECT 1 FROM host_groups p WHERE p.id = service_checks.group_id));
ALTER TABLE service_check_results ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON service_check_results USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = service_check_results.agent_id));
CREATE POLICY named_rows ON service_check_results AS RESTRICTIVE USING (true) WITH CHECK (
    EXISTS (SELECT 1 FROM service_checks p WHERE p.id = service_check_results.check_id));

SELECT invoker_grant_tenant_role();
