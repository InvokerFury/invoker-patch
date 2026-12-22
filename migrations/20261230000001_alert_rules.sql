-- Sprint 7: alert scanning.

-- When a fix became available for an open finding (fix_available went
-- from false to true), so "new fix available" can be announced once.
ALTER TABLE vulnerability_assessments ADD COLUMN fix_available_at TIMESTAMPTZ;

-- Watermarks of the periodic alert scanners: everything up to
-- scanned_until has been turned into alert events.
CREATE TABLE alert_scan_state (
    name          TEXT PRIMARY KEY,
    scanned_until TIMESTAMPTZ NOT NULL
);
-- Start from now: findings that existed before alerting was installed are
-- covered by the per-host problem events, not announced as "new".
INSERT INTO alert_scan_state (name, scanned_until) VALUES ('vulnerability', now());

-- Open problem events of one kind per host (scanner reconciliation).
CREATE INDEX alert_events_open_kind_idx ON alert_events (kind, agent_id)
    WHERE state <> 'resolved' AND recovery_of IS NULL;
