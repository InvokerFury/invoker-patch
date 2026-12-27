-- For how long hosts were heard of, by day (UTC), for availability (SLA)
-- reports. See docs/operations/availability.md.

CREATE TABLE host_availability_daily (
    agent_id     UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    day          DATE NOT NULL,
    up_secs      DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (up_secs >= 0),
    down_secs    DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (down_secs >= 0),
    -- Silent while Invoker was patching the host.
    planned_secs DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (planned_secs >= 0),
    -- Unplanned ones that began on this day.
    outages      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent_id, day)
) WITH (fillfactor = 70);
CREATE INDEX host_availability_daily_day_idx ON host_availability_daily (day);

-- How far the worker has counted.
CREATE TABLE host_availability_state (
    agent_id      UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    counted_until TIMESTAMPTZ NOT NULL,
    -- In an unplanned outage.
    down          BOOLEAN NOT NULL
) WITH (fillfactor = 70);

ALTER TABLE host_availability_daily ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON host_availability_daily USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = host_availability_daily.agent_id));
ALTER TABLE host_availability_state ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON host_availability_state USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = host_availability_state.agent_id));

ALTER TABLE report_schedules DROP CONSTRAINT report_schedules_kind_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_kind_check
    CHECK (kind IN ('vulnerabilities', 'compliance', 'patches', 'inventory', 'benchmark', 'pci_dss', 'iso_27001', 'risks',
                    'availability'));
-- Of an availability report, in percent.
ALTER TABLE report_schedules ADD COLUMN target DOUBLE PRECISION CHECK (target BETWEEN 50 AND 100);

SELECT invoker_grant_tenant_role();
