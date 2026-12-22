-- Data the dashboard needs that no other table keeps.

-- Hourly fleet package totals, for the package trend chart. One small row
-- per hour, purged with the compliance history.
CREATE TABLE fleet_package_history (
    captured_hour     TIMESTAMPTZ PRIMARY KEY,
    hosts             INTEGER NOT NULL CHECK (hosts >= 0),
    -- Active hosts that had reported their updates.
    hosts_reporting   INTEGER NOT NULL CHECK (hosts_reporting >= 0),
    total_packages    BIGINT NOT NULL CHECK (total_packages >= 0),
    outdated_packages BIGINT NOT NULL CHECK (outdated_packages >= 0),
    security_updates  BIGINT NOT NULL CHECK (security_updates >= 0)
);

-- Which alerts each user has read. Reading is personal; acknowledging
-- (alert_events.state) is shared and stops escalation.
CREATE TABLE alert_reads (
    user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    alert_id BIGINT NOT NULL REFERENCES alert_events(id) ON DELETE CASCADE,
    read_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, alert_id)
);
CREATE INDEX alert_reads_alert_idx ON alert_reads (alert_id);
