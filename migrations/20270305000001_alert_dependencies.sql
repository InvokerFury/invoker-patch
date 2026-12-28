-- Alert dependencies: what is reached through a host, check or network
-- device. Its alerts wait while that thing is down. See
-- docs/operations/alert-dependencies.md.
CREATE TABLE alert_dependencies (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
                    REFERENCES tenants(id),
    -- What is in front: one of these.
    front_agent_id  UUID UNIQUE REFERENCES agents(id) ON DELETE CASCADE,
    front_check_id  UUID UNIQUE REFERENCES external_checks(id) ON DELETE CASCADE,
    front_device_id UUID UNIQUE REFERENCES snmp_devices(id) ON DELETE CASCADE,
    -- What is reached through it.
    agent_ids       UUID[] NOT NULL DEFAULT '{}',
    group_ids       UUID[] NOT NULL DEFAULT '{}',
    check_ids       UUID[] NOT NULL DEFAULT '{}',
    device_ids      UUID[] NOT NULL DEFAULT '{}',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(front_agent_id, front_check_id, front_device_id) = 1),
    CHECK (cardinality(agent_ids) + cardinality(group_ids) + cardinality(check_ids) + cardinality(device_ids) > 0)
);
CREATE INDEX alert_dependencies_tenant_idx ON alert_dependencies (tenant_id);
ALTER TABLE alert_dependencies ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON alert_dependencies USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON alert_dependencies AS RESTRICTIVE USING (true) WITH CHECK (
    (front_agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = alert_dependencies.front_agent_id))
    AND (front_check_id IS NULL
         OR EXISTS (SELECT 1 FROM external_checks p WHERE p.id = alert_dependencies.front_check_id))
    AND (front_device_id IS NULL
         OR EXISTS (SELECT 1 FROM snmp_devices p WHERE p.id = alert_dependencies.front_device_id)));

-- Somebody was told of the alert that this one took the place of.
ALTER TABLE alert_events ADD COLUMN told_before BOOLEAN NOT NULL DEFAULT FALSE;

-- Outages that ended a moment ago.
CREATE INDEX alert_events_outage_ended_idx ON alert_events (resolved_at)
    WHERE state = 'resolved' AND recovery_of IS NULL
      AND kind IN ('host.offline', 'external.unavailable', 'network.device_down');

SELECT invoker_grant_tenant_role();
