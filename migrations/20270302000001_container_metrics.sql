-- What each container used over time. See docs/operations/docker.md.
--
-- Kept by name: a container that is created again, for example with a newer
-- image, keeps its history. Rows cover 5 minutes, because a host can have
-- many containers.
CREATE TABLE container_metrics (
    agent_id   UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    at         TIMESTAMPTZ NOT NULL,
    name       TEXT NOT NULL,
    samples    INTEGER NOT NULL,
    -- Percent of all processor time of the host.
    cpu_sum    DOUBLE PRECISION NOT NULL,
    cpu_max    REAL NOT NULL,
    -- Bytes.
    memory_sum DOUBLE PRECISION NOT NULL,
    memory_max BIGINT NOT NULL,
    PRIMARY KEY (agent_id, name, at)
) PARTITION BY RANGE (at);

-- Yesterday until three days ahead, one partition for each day (UTC). Safe
-- at any time and from several processes.
CREATE FUNCTION container_metrics_create_partitions() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    d DATE;
    today DATE := (now() AT TIME ZONE 'UTC')::date;
    part TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('container_metrics_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR i IN -1..3 LOOP
        d := today + i;
        part := 'container_metrics_' || to_char(d, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF container_metrics FOR VALUES FROM (%L) TO (%L)',
                part, d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00');
        END IF;
    END LOOP;
END $$;

-- Drops the partitions of days that ended more than `keep_days` days ago.
CREATE FUNCTION container_metrics_drop_partitions(keep_days INTEGER) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE
    part TEXT;
    dropped BIGINT := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('container_metrics_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR part IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'container_metrics'::regclass AND c.relname ~ '^container_metrics_[0-9]{8}$'
          AND to_date(right(c.relname, 8), 'YYYYMMDD') < (now() AT TIME ZONE 'UTC')::date - keep_days
    LOOP
        EXECUTE format('DROP TABLE %I', part);
        dropped := dropped + 1;
    END LOOP;
    RETURN dropped;
END $$;

SELECT container_metrics_create_partitions();

-- The same for each hour, kept longer.
CREATE TABLE container_metrics_hourly (
    agent_id   UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    at         TIMESTAMPTZ NOT NULL,
    name       TEXT NOT NULL,
    samples    INTEGER NOT NULL,
    cpu_sum    DOUBLE PRECISION NOT NULL,
    cpu_max    REAL NOT NULL,
    memory_sum DOUBLE PRECISION NOT NULL,
    memory_max BIGINT NOT NULL,
    PRIMARY KEY (agent_id, name, at)
);
CREATE INDEX container_metrics_hourly_at_idx ON container_metrics_hourly (at);

ALTER TABLE container_metrics ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON container_metrics USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = container_metrics.agent_id));
ALTER TABLE container_metrics_hourly ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON container_metrics_hourly USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = container_metrics_hourly.agent_id));

SELECT invoker_grant_tenant_role();
