-- Limits of the alerts on hosts that were set in the dashboard. What is not
-- here comes from the configuration of the server. See
-- docs/architecture/adr/0025-alert-limits.md.
CREATE TABLE alert_limits (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    -- NULL: for all hosts of the customer.
    group_id     UUID REFERENCES host_groups(id),
    -- Names of settings with a number each; 0 turns the alert off.
    limits       JSONB NOT NULL CHECK (jsonb_typeof(limits) = 'object' AND limits <> '{}'),
    updater_name TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (tenant_id, group_id)
);
CREATE INDEX alert_limits_group_idx ON alert_limits (group_id);
ALTER TABLE alert_limits ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON alert_limits USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON alert_limits AS RESTRICTIVE USING (true) WITH CHECK (
    group_id IS NULL OR EXISTS (SELECT 1 FROM host_groups p WHERE p.id = alert_limits.group_id));

SELECT invoker_grant_tenant_role();
