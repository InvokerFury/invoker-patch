-- What each filesystem, disk and network card did over time. See
-- docs/operations/host-metrics.md. The totals of a host are in host_metrics.
--
-- Rows cover 5 minutes, because a host can have many devices.
CREATE TABLE device_metrics (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL,
    -- 'filesystem', 'disk' or 'interface'.
    kind        TEXT NOT NULL CHECK (kind IN ('filesystem', 'disk', 'interface')),
    -- Mount point, or name of the device.
    name        TEXT NOT NULL,
    samples     INTEGER NOT NULL,
    -- Percent: space used, time busy, or use of the speed of the card.
    -- Fewer samples where it is not known.
    use_samples INTEGER NOT NULL,
    use_sum     DOUBLE PRECISION NOT NULL,
    use_max     REAL,
    -- Bytes per second: read or received, written or sent. 0 for a filesystem.
    in_sum      DOUBLE PRECISION NOT NULL,
    in_max      BIGINT NOT NULL,
    out_sum     DOUBLE PRECISION NOT NULL,
    out_max     BIGINT NOT NULL,
    -- Inodes used in percent, milliseconds for a request to a disk, or errors
    -- per second of a card.
    detail_samples INTEGER NOT NULL,
    detail_sum  DOUBLE PRECISION NOT NULL,
    detail_max  REAL,
    PRIMARY KEY (agent_id, kind, name, at)
) PARTITION BY RANGE (at);

-- Yesterday until three days ahead, one partition for each day (UTC). Safe
-- at any time and from several processes.
CREATE FUNCTION device_metrics_create_partitions() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    d DATE;
    today DATE := (now() AT TIME ZONE 'UTC')::date;
    part TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('device_metrics_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR i IN -1..3 LOOP
        d := today + i;
        part := 'device_metrics_' || to_char(d, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF device_metrics FOR VALUES FROM (%L) TO (%L)',
                part, d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00');
        END IF;
    END LOOP;
END $$;

-- Drops the partitions of days that ended more than `keep_days` days ago.
CREATE FUNCTION device_metrics_drop_partitions(keep_days INTEGER) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE
    part TEXT;
    dropped BIGINT := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('device_metrics_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR part IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'device_metrics'::regclass AND c.relname ~ '^device_metrics_[0-9]{8}$'
          AND to_date(right(c.relname, 8), 'YYYYMMDD') < (now() AT TIME ZONE 'UTC')::date - keep_days
    LOOP
        EXECUTE format('DROP TABLE %I', part);
        dropped := dropped + 1;
    END LOOP;
    RETURN dropped;
END $$;

SELECT device_metrics_create_partitions();

-- The same for each hour, kept longer.
CREATE TABLE device_metrics_hourly (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('filesystem', 'disk', 'interface')),
    name        TEXT NOT NULL,
    samples     INTEGER NOT NULL,
    use_samples INTEGER NOT NULL,
    use_sum     DOUBLE PRECISION NOT NULL,
    use_max     REAL,
    in_sum      DOUBLE PRECISION NOT NULL,
    in_max      BIGINT NOT NULL,
    out_sum     DOUBLE PRECISION NOT NULL,
    out_max     BIGINT NOT NULL,
    detail_samples INTEGER NOT NULL,
    detail_sum  DOUBLE PRECISION NOT NULL,
    detail_max  REAL,
    PRIMARY KEY (agent_id, kind, name, at)
);
-- For the clean-up, and to count the names a host has used in an hour.
CREATE INDEX device_metrics_hourly_at_idx ON device_metrics_hourly (at, agent_id);
CREATE INDEX container_metrics_hourly_at_agent_idx ON container_metrics_hourly (at, agent_id);
DROP INDEX container_metrics_hourly_at_idx;

ALTER TABLE device_metrics ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_metrics USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = device_metrics.agent_id));
ALTER TABLE device_metrics_hourly ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_metrics_hourly USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = device_metrics_hourly.agent_id));

SELECT invoker_grant_tenant_role();
