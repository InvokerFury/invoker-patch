-- Resource metrics of hosts, sent by agents: raw samples for days, hourly
-- figures for months, and the newest sample of each host.

-- Raw samples, one partition for each UTC day: old days are dropped as a
-- table instead of deleted row by row.
CREATE TABLE host_metrics (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    sampled_at      TIMESTAMPTZ NOT NULL,
    -- Percent of all processor time.
    cpu             REAL NOT NULL,
    iowait          REAL NOT NULL,
    steal           REAL NOT NULL,
    load1           REAL NOT NULL,
    -- Percent of the total. NULL: the host has no swap.
    memory          REAL NOT NULL,
    swap            REAL,
    -- Percent of the last minute that work waited. NULL: not offered by the kernel.
    pressure_cpu    REAL,
    pressure_memory REAL,
    pressure_io     REAL,
    -- Bytes per second, all disks and all counted interfaces.
    disk_read       BIGINT NOT NULL,
    disk_write      BIGINT NOT NULL,
    -- Percent, the busiest disk. NULL: no disk seen.
    disk_busy       REAL,
    net_rx          BIGINT NOT NULL,
    net_tx          BIGINT NOT NULL,
    -- Errors and dropped packets per second.
    net_problems    REAL NOT NULL,
    tcp             INTEGER,
    oom_kills       INTEGER,
    PRIMARY KEY (agent_id, sampled_at)
) PARTITION BY RANGE (sampled_at);

-- Creates the partitions from yesterday until three days ahead. Safe to run
-- at any time and from several processes.
CREATE FUNCTION host_metrics_create_partitions() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    d DATE;
    today DATE := (now() AT TIME ZONE 'UTC')::date;
    part TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('host_metrics_partitions'));
    -- A new partition needs a lock on the table; do not queue up behind a
    -- long query and block every agent.
    PERFORM set_config('lock_timeout', '5s', true);
    FOR i IN -1..3 LOOP
        d := today + i;
        part := 'host_metrics_' || to_char(d, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF host_metrics FOR VALUES FROM (%L) TO (%L)',
                part, d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00');
        END IF;
    END LOOP;
END $$;

-- Drops the partitions of days that ended more than `keep_days` days ago.
CREATE FUNCTION host_metrics_drop_partitions(keep_days INTEGER) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE
    part TEXT;
    dropped BIGINT := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('host_metrics_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR part IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'host_metrics'::regclass AND c.relname ~ '^host_metrics_[0-9]{8}$'
          AND to_date(right(c.relname, 8), 'YYYYMMDD') < (now() AT TIME ZONE 'UTC')::date - keep_days
    LOOP
        EXECUTE format('DROP TABLE %I', part);
        dropped := dropped + 1;
    END LOOP;
    RETURN dropped;
END $$;

SELECT host_metrics_create_partitions();

-- One row for each host and hour. Sums, so that several hours or hosts can
-- be averaged correctly.
CREATE TABLE host_metrics_hourly (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    hour            TIMESTAMPTZ NOT NULL,
    samples         INTEGER NOT NULL,
    cpu_sum         DOUBLE PRECISION NOT NULL,
    cpu_max         REAL NOT NULL,
    iowait_sum      DOUBLE PRECISION NOT NULL,
    steal_sum       DOUBLE PRECISION NOT NULL,
    load1_sum       DOUBLE PRECISION NOT NULL,
    memory_sum      DOUBLE PRECISION NOT NULL,
    memory_max      REAL NOT NULL,
    swap_sum        DOUBLE PRECISION,
    disk_read_sum   DOUBLE PRECISION NOT NULL,
    disk_write_sum  DOUBLE PRECISION NOT NULL,
    disk_busy_max   REAL,
    net_rx_sum      DOUBLE PRECISION NOT NULL,
    net_tx_sum      DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (agent_id, hour)
);
CREATE INDEX host_metrics_hourly_hour_idx ON host_metrics_hourly (hour);

-- The newest sample of each host.
CREATE TABLE host_metrics_latest (
    agent_id        UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    sampled_at      TIMESTAMPTZ NOT NULL,
    -- As sent by the agent, with every core, disk, filesystem and interface.
    sample          JSONB NOT NULL,
    -- Mean of the 15 minutes until the sample: a short peak is no problem.
    cpu             REAL NOT NULL,
    memory          REAL NOT NULL,
    -- The fullest filesystem, in percent as `df` shows it.
    disk            REAL,
    disk_mount      TEXT
);

INSERT INTO permissions (code, description) VALUES
    ('metrics.read', 'View resource metrics of hosts');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, 'metrics.read' FROM roles r
WHERE r.name IN ('administrator', 'security_analyst', 'patch_operator', 'auditor');
