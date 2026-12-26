-- Runbooks: typed steps that a host carries out in one signed job. See
-- docs/architecture/adr/0013-runbooks.md.

CREATE TABLE runbooks (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description  TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
    version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    -- As sent to the agent, with "{service}" where the service is chosen for each run.
    steps        JSONB NOT NULL CHECK (jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND 10),
    updater_name TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT runbooks_name_key UNIQUE (tenant_id, name)
);

-- Every version, the current one included.
CREATE TABLE runbook_versions (
    runbook_id   UUID NOT NULL REFERENCES runbooks(id) ON DELETE CASCADE,
    version      INTEGER NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL,
    steps        JSONB NOT NULL,
    author_name  TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (runbook_id, version)
);

CREATE TABLE runbook_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    -- Without a reference: those of the platform are not in the table, and a
    -- run stays readable after its runbook is gone.
    runbook_id      UUID NOT NULL,
    name            TEXT NOT NULL,
    version         INTEGER NOT NULL,
    steps           JSONB NOT NULL CHECK (jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND 10),
    changes_host    BOOLEAN NOT NULL,
    note            TEXT CHECK (char_length(note) <= 1000),
    status          TEXT NOT NULL DEFAULT 'requested' CHECK (status IN
        ('requested', 'rejected', 'cancelled', 'expired', 'queued', 'running', 'completed', 'failed')),
    risk            TEXT NOT NULL CHECK (risk IN ('medium', 'high')),
    policy_note     TEXT,
    requested_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    requester_name  TEXT NOT NULL,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    decider_name    TEXT,
    decided_at      TIMESTAMPTZ,
    job_id          UUID UNIQUE REFERENCES agent_jobs(id) ON DELETE SET NULL,
    finished_at     TIMESTAMPTZ,
    error           TEXT,
    -- What the agent found, one entry for each step it reached.
    results         JSONB NOT NULL DEFAULT '[]',
    -- The output of the steps was deleted after its retention time.
    output_deleted  BOOLEAN NOT NULL DEFAULT FALSE,
    failure_notified BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX runbook_runs_open_idx ON runbook_runs (agent_id) WHERE status IN ('requested', 'queued', 'running');
CREATE INDEX runbook_runs_requested_idx ON runbook_runs (requested_at DESC);
CREATE INDEX runbook_runs_host_idx ON runbook_runs (agent_id, requested_at DESC);
CREATE INDEX runbook_runs_output_idx ON runbook_runs (finished_at) WHERE NOT output_deleted;

-- Older agents do not know the operation and would never answer.
ALTER TABLE agents ADD COLUMN runs_steps BOOLEAN NOT NULL DEFAULT FALSE;
-- Whether a model may read what runbooks printed, such as lines of a log.
ALTER TABLE ai_settings ADD COLUMN share_output BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check
    CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory', 'update_agent',
                    'benchmark_scan', 'restart_services', 'check_health', 'run_steps'));

ALTER TABLE decisions DROP CONSTRAINT decisions_action_check;
ALTER TABLE decisions ADD CONSTRAINT decisions_action_check CHECK (action IN
    ('patch.apply', 'service.restart', 'agent.update', 'exception.accept', 'policy.activate', 'runbook.run'));
ALTER TABLE action_policies DROP CONSTRAINT action_policies_action_check;
ALTER TABLE action_policies ADD CONSTRAINT action_policies_action_check
    CHECK (action IN ('service.restart', 'patch.apply', 'runbook.run'));
ALTER TABLE action_policies DROP CONSTRAINT action_policies_check;
ALTER TABLE action_policies ADD CONSTRAINT action_policies_check
    CHECK (mode <> 'autonomous' OR (action IN ('service.restart', 'runbook.run') AND environment IS NOT NULL));

-- As before, and for a runbook exactly the steps that were approved. One
-- person may start one that only reads.
CREATE OR REPLACE FUNCTION agent_jobs_need_decision() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    d decisions%ROWTYPE;
    host TEXT := NEW.agent_id::text;
BEGIN
    IF NEW.kind IN ('dry_run', 'refresh_metadata', 'collect_inventory', 'benchmark_scan', 'check_health') THEN
        RETURN NEW;
    END IF;
    SELECT x.* INTO d FROM decisions x JOIN agents a ON a.tenant_id = x.tenant_id
        WHERE x.id = NEW.decision_id AND a.id = NEW.agent_id AND x.outcome = 'approved';
    IF NOT FOUND OR NOT COALESCE(CASE NEW.kind
        WHEN 'apply' THEN d.action = 'patch.apply' AND d.scope ->> host = NEW.operation ->> 'expected_plan'
        WHEN 'reboot' THEN d.action = 'patch.apply' AND d.reboot AND d.scope ? host
        WHEN 'restart_services' THEN d.action = 'service.restart' AND d.scope -> host = NEW.operation -> 'services'
        WHEN 'update_agent' THEN d.action = 'agent.update' AND d.scope ->> host = NEW.operation ->> 'release_id'
        WHEN 'run_steps' THEN d.action = 'runbook.run' AND d.scope -> host = NEW.operation -> 'steps'
            AND (d.basis <> 'direct' OR NOT jsonb_path_exists(NEW.operation -> 'steps',
                '$[*] ? (!(@.step == "service_status" || @.step == "service_log" || @.step == "top_processes"
                    || @.step == "disk_usage" || @.step == "test_config" || @.step == "check"))'))
        END, FALSE)
    THEN
        RAISE EXCEPTION 'no decision covers this % job', NEW.kind
            USING ERRCODE = 'check_violation', CONSTRAINT = 'agent_jobs_need_decision';
    END IF;
    RETURN NEW;
END $$;

ALTER TABLE runbooks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON runbooks USING (tenant_id = invoker_tenant_id());
ALTER TABLE runbook_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON runbook_versions USING (runbook_id IN (SELECT p.id FROM runbooks p))
    WITH CHECK (EXISTS (SELECT 1 FROM runbooks p WHERE p.id = runbook_versions.runbook_id));
ALTER TABLE runbook_runs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON runbook_runs USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = runbook_runs.agent_id));
CREATE POLICY named_rows ON runbook_runs AS RESTRICTIVE USING (true) WITH CHECK (
    (requested_by IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = runbook_runs.requested_by))
    AND (decided_by IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = runbook_runs.decided_by))
    AND (job_id IS NULL OR EXISTS (SELECT 1 FROM agent_jobs p WHERE p.id = runbook_runs.job_id)));

INSERT INTO permissions (code, description) VALUES
    ('runbooks.read', 'View runbooks, their runs and what they printed'),
    ('runbooks.write', 'Create, change and delete runbooks'),
    ('runbooks.run', 'Start runbooks that only read, and ask for those that change a host'),
    ('runbooks.approve', 'Approve runbooks that change a host');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r, permissions p WHERE r.is_builtin AND p.code LIKE 'runbooks.%'
    AND (r.name = 'administrator'
        OR (r.name IN ('security_analyst', 'patch_operator') AND p.code IN ('runbooks.read', 'runbooks.run')));

CREATE TRIGGER live_runbook_runs AFTER INSERT OR UPDATE ON runbook_runs
    FOR EACH ROW EXECUTE FUNCTION notify_live('runbooks');

SELECT invoker_grant_tenant_role();
