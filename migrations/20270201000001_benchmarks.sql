-- CIS benchmark scans. Scans only check a host and never change it.

ALTER TABLE agents
    -- NULL: an agent that cannot run scans, or no inventory from it yet.
    ADD COLUMN scanner_openscap BOOLEAN,
    -- Installed benchmark content for the operating system.
    ADD COLUMN scanner_content  TEXT;

ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check
    CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory', 'update_agent', 'benchmark_scan'));

CREATE TABLE benchmark_scans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    job_id          UUID UNIQUE REFERENCES agent_jobs(id) ON DELETE SET NULL,
    profile         TEXT NOT NULL CHECK (profile IN ('cis_level1_server', 'cis_level2_server')),
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    -- NULL for scans of the schedule.
    requested_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    error           TEXT,
    benchmark       TEXT,
    content_version TEXT,
    score           DOUBLE PRECISION CHECK (score BETWEEN 0 AND 100),
    passed          INTEGER,
    failed          INTEGER,
    unclear         INTEGER,
    not_applicable  INTEGER
);
CREATE INDEX benchmark_scans_host_idx ON benchmark_scans (agent_id, profile, requested_at DESC);
CREATE UNIQUE INDEX benchmark_scans_active_idx ON benchmark_scans (agent_id) WHERE status IN ('queued', 'running');

-- Results of the latest completed scan of each host and profile.
CREATE TABLE benchmark_rules (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    profile         TEXT NOT NULL,
    rule_id         TEXT NOT NULL,
    title           TEXT NOT NULL,
    section         TEXT,
    severity        TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low', 'unknown')),
    result          TEXT NOT NULL CHECK (result IN ('pass', 'fail', 'unclear')),
    -- First scan in a row with this result.
    since           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, profile, rule_id)
);
CREATE INDEX benchmark_rules_failed_idx ON benchmark_rules (profile, rule_id) WHERE result = 'fail';

-- One row at most: scan all hosts that can be scanned every N days.
CREATE TABLE benchmark_schedule (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    profile         TEXT NOT NULL CHECK (profile IN ('cis_level1_server', 'cis_level2_server')),
    interval_days   INTEGER NOT NULL CHECK (interval_days BETWEEN 1 AND 90),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE report_schedules DROP CONSTRAINT report_schedules_kind_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_kind_check
    CHECK (kind IN ('vulnerabilities', 'compliance', 'patches', 'inventory', 'benchmark'));

INSERT INTO permissions (code, description) VALUES
    ('benchmarks.scan', 'Start CIS benchmark scans and set their schedule');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, 'benchmarks.scan' FROM roles r
WHERE r.name IN ('administrator', 'security_analyst', 'patch_operator');
