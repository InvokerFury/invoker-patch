-- Requests to restart services that still use files an update replaced. A
-- second person approves; the agent decides again on the host whether each
-- service needs the restart.

ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check
    CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory', 'update_agent',
                    'benchmark_scan', 'restart_services'));

-- Older agents do not know the operation and would never answer.
ALTER TABLE agents ADD COLUMN restarts_services BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE service_restarts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    services        TEXT[] NOT NULL CHECK (cardinality(services) BETWEEN 1 AND 50),
    note            TEXT CHECK (char_length(note) <= 1000),
    status          TEXT NOT NULL DEFAULT 'requested' CHECK (status IN
        ('requested', 'rejected', 'cancelled', 'expired', 'queued', 'running', 'completed', 'failed')),
    requested_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    requester_name  TEXT NOT NULL,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    decider_name    TEXT,
    decided_at      TIMESTAMPTZ,
    job_id          UUID UNIQUE REFERENCES agent_jobs(id) ON DELETE SET NULL,
    finished_at     TIMESTAMPTZ,
    error           TEXT,
    -- What the agent did with each service.
    results         JSONB NOT NULL DEFAULT '[]',
    failure_notified BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX service_restarts_open_idx ON service_restarts (agent_id)
    WHERE status IN ('requested', 'queued', 'running');
CREATE INDEX service_restarts_requested_idx ON service_restarts (requested_at DESC);
CREATE INDEX service_restarts_host_idx ON service_restarts (agent_id, requested_at DESC);

CREATE TRIGGER live_service_restarts AFTER INSERT OR UPDATE ON service_restarts
    FOR EACH ROW EXECUTE FUNCTION notify_live('patch_jobs');
