-- Network devices that the server reads over SNMP, their ports, and the
-- traffic of these. See docs/operations/network-devices.md.

CREATE TABLE snmp_devices (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    -- Address and login without its secret, checked by the API.
    access        JSONB NOT NULL CHECK (jsonb_typeof(access) = 'object'),
    -- Community or passwords, sealed with the master key.
    secret        TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    interval_secs INTEGER NOT NULL CHECK (interval_secs BETWEEN 60 AND 3600),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    updater_name  TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- What was found last. NULL: not read yet.
    state         TEXT CHECK (state IN ('ok', 'failing', 'unknown')),
    -- Failures in a row, counted up to two.
    failures      SMALLINT NOT NULL DEFAULT 0,
    detail        TEXT,
    since         TIMESTAMPTZ,
    checked_at    TIMESTAMPTZ,

    -- What the device said when it answered last.
    answered_at   TIMESTAMPTZ,
    sys_name      TEXT,
    description   TEXT,
    location      TEXT,
    -- Hundredths of a second since it started.
    uptime        BIGINT,
    more_ports    BOOLEAN NOT NULL DEFAULT FALSE,

    next_run_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A worker is at it. Taken over when it does not finish.
    claimed_at    TIMESTAMPTZ,
    CONSTRAINT snmp_devices_name_key UNIQUE (tenant_id, name)
);
CREATE INDEX snmp_devices_due_idx ON snmp_devices (next_run_at) WHERE enabled;

CREATE TABLE snmp_ports (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id     UUID NOT NULL REFERENCES snmp_devices(id) ON DELETE CASCADE,
    -- Known by its name, because a restart can change the number.
    name          TEXT NOT NULL,
    if_index      BIGINT NOT NULL,
    alias         TEXT,
    speed_mbps    BIGINT,
    -- Not turned off by the administrator of the device.
    enabled       BOOLEAN NOT NULL,
    state         TEXT NOT NULL,
    since         TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A person wants an alert when it has a problem.
    watched       BOOLEAN NOT NULL DEFAULT FALSE,
    problem       TEXT CHECK (problem IN ('down', 'errors')),
    -- Readings in a row with this problem, counted up to two.
    bad           SMALLINT NOT NULL DEFAULT 0,
    problem_since TIMESTAMPTZ,
    -- The last counters, to find the difference. NULL: start again.
    counters      JSONB,
    -- In the last interval. NULL: not known.
    in_bps        BIGINT,
    out_bps       BIGINT,
    error_percent DOUBLE PRECISION,
    UNIQUE (device_id, name)
);

-- What went through a port, in steps of 10 minutes and of an hour. Only
-- while it is up.
CREATE TABLE snmp_traffic (
    port_id     BIGINT NOT NULL REFERENCES snmp_ports(id) ON DELETE CASCADE,
    minutes     SMALLINT NOT NULL CHECK (minutes IN (10, 60)),
    start       TIMESTAMPTZ NOT NULL,
    secs        DOUBLE PRECISION NOT NULL,
    in_bytes    BIGINT NOT NULL,
    out_bytes   BIGINT NOT NULL,
    -- The highest rate of one interval.
    in_max_bps  BIGINT NOT NULL,
    out_max_bps BIGINT NOT NULL,
    errors      BIGINT NOT NULL,
    discards    BIGINT NOT NULL,
    PRIMARY KEY (port_id, minutes, start)
);
CREATE INDEX snmp_traffic_start_idx ON snmp_traffic (minutes, start);

ALTER TABLE snmp_devices ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON snmp_devices USING (tenant_id = invoker_tenant_id());
ALTER TABLE snmp_ports ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON snmp_ports USING (device_id IN (SELECT p.id FROM snmp_devices p))
    WITH CHECK (EXISTS (SELECT 1 FROM snmp_devices p WHERE p.id = snmp_ports.device_id));
ALTER TABLE snmp_traffic ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON snmp_traffic USING (port_id IN (SELECT p.id FROM snmp_ports p))
    WITH CHECK (EXISTS (SELECT 1 FROM snmp_ports p WHERE p.id = snmp_traffic.port_id));

SELECT invoker_grant_tenant_role();
