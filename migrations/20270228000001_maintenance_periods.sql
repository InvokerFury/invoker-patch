-- Maintenance periods: while one is open for a host, website or device, its
-- monitoring alerts are recorded but not sent, and downtime counts as
-- planned. See docs/operations/maintenance.md.

CREATE TABLE maintenance_periods (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
                       REFERENCES tenants(id),
    name               TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    reason             TEXT NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
    -- Once.
    starts_at          TIMESTAMPTZ,
    ends_at            TIMESTAMPTZ,
    -- Every week, on these ISO weekdays, in the time of this offset.
    days_of_week       SMALLINT[] CHECK (cardinality(days_of_week) BETWEEN 1 AND 7
                                         AND days_of_week <@ ARRAY[1, 2, 3, 4, 5, 6, 7]::smallint[]),
    start_time         TIME,
    duration_minutes   INTEGER CHECK (duration_minutes BETWEEN 15 AND 1440),
    utc_offset_minutes INTEGER CHECK (utc_offset_minutes BETWEEN -840 AND 840),
    -- What it covers: everything, or whatever any of these lists names.
    everything         BOOLEAN NOT NULL DEFAULT FALSE,
    agent_ids          UUID[] NOT NULL DEFAULT '{}',
    group_ids          UUID[] NOT NULL DEFAULT '{}',
    environments       TEXT[] NOT NULL DEFAULT '{}',
    check_ids          UUID[] NOT NULL DEFAULT '{}',
    device_ids         UUID[] NOT NULL DEFAULT '{}',
    -- Since when it covers this and takes place at these times. Downtime
    -- before that is not planned.
    covers_since       TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by_name    TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (CASE WHEN days_of_week IS NULL
        THEN starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at >= starts_at
             AND num_nonnulls(start_time, duration_minutes, utc_offset_minutes) = 0
        ELSE num_nonnulls(starts_at, ends_at) = 0
             AND num_nonnulls(start_time, duration_minutes, utc_offset_minutes) = 3 END),
    CHECK (everything OR cardinality(agent_ids) + cardinality(group_ids) + cardinality(environments)
           + cardinality(check_ids) + cardinality(device_ids) > 0)
);
CREATE INDEX maintenance_periods_tenant_idx ON maintenance_periods (tenant_id);
ALTER TABLE maintenance_periods ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON maintenance_periods USING (tenant_id = invoker_tenant_id());

-- When the period that is open at `at` ends; null when it is not open. A
-- weekly one may have started the day before.
CREATE FUNCTION maintenance_until(m maintenance_periods, at TIMESTAMPTZ) RETURNS TIMESTAMPTZ
    LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN m.days_of_week IS NULL
        THEN CASE WHEN m.starts_at <= at AND at < m.ends_at THEN m.ends_at END
        ELSE (SELECT max(at + (s.start + make_interval(mins => m.duration_minutes) - l.now))
              FROM (SELECT at AT TIME ZONE 'UTC' + make_interval(mins => m.utc_offset_minutes) AS now) l
              CROSS JOIN LATERAL (SELECT l.now::date - back + m.start_time AS start FROM generate_series(0, 1) back) s
              WHERE extract(isodow FROM s.start)::smallint = ANY(m.days_of_week)
                AND s.start <= l.now AND l.now < s.start + make_interval(mins => m.duration_minutes)) END
$$;

-- 'held': recorded during a maintenance period. When it is over, the alert
-- is sent if the problem is still there.
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_status_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_status_check
    CHECK (status IN ('pending', 'sending', 'sent', 'failed', 'dead', 'suppressed', 'held'));
-- The end of the maintenance period that held it back.
ALTER TABLE alert_events ADD COLUMN released_at TIMESTAMPTZ;
CREATE INDEX notification_deliveries_held_idx ON notification_deliveries (event_id) WHERE status = 'held';

-- Down during a maintenance period.
ALTER TABLE external_check_hours ADD COLUMN planned_secs INTEGER NOT NULL DEFAULT 0;

UPDATE permissions SET description = 'Manage maintenance windows, maintenance periods and patch policies'
    WHERE code = 'maintenance.write';

SELECT invoker_grant_tenant_role();
