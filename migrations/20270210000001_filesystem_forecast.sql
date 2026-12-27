-- Use of filesystems day by day, and when they are expected to be full.

-- The last figures of each UTC day, written by the worker from the newest
-- sample of the host.
CREATE TABLE host_filesystem_daily (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    mount_point     TEXT NOT NULL CHECK (octet_length(mount_point) <= 1024),
    day             DATE NOT NULL,
    sampled_at      TIMESTAMPTZ NOT NULL,
    used_bytes      BIGINT NOT NULL,
    available_bytes BIGINT NOT NULL,
    PRIMARY KEY (agent_id, mount_point, day)
);
CREATE INDEX host_filesystem_daily_day_idx ON host_filesystem_daily (day);

-- Calculated again every hour while the host reports.
CREATE TABLE host_filesystem_forecast (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    mount_point     TEXT NOT NULL CHECK (octet_length(mount_point) <= 1024),
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- short_history: too few days to say anything.
    -- unclear: it may fill up, but its use changes too much to give a date.
    -- not_soon: not expected to be full within 90 days.
    -- full: nothing is left now.
    -- filling: expected to be full at full_at.
    status          TEXT NOT NULL CHECK (status IN ('short_history', 'unclear', 'not_soon', 'full', 'filling')),
    used_bytes      BIGINT NOT NULL,
    available_bytes BIGINT NOT NULL,
    -- Days between the first and the last day of history used.
    history_days    REAL NOT NULL,
    growth_per_day  DOUBLE PRECISION,
    -- An 80 % interval. full_latest is NULL when it is more than a year away.
    full_earliest   TIMESTAMPTZ,
    full_at         TIMESTAMPTZ,
    full_latest     TIMESTAMPTZ,
    PRIMARY KEY (agent_id, mount_point),
    CHECK ((status = 'filling') = (full_at IS NOT NULL AND full_earliest IS NOT NULL))
);
CREATE INDEX host_filesystem_forecast_full_idx ON host_filesystem_forecast (full_at) WHERE status = 'filling';
