-- One record of every decision about an action, and policies that say how an
-- action is approved. See docs/architecture/adr/0011-decisions.md.

CREATE TABLE action_policies (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    action          TEXT NOT NULL CHECK (action IN ('service.restart', 'patch.apply')),
    mode            TEXT NOT NULL CHECK (mode IN ('recommend', 'approval', 'autonomous')),
    -- NULL: every group, every environment. A group that is used cannot be
    -- deleted, because the policy would then cover every host.
    group_id        UUID REFERENCES host_groups(id),
    environment     TEXT CHECK (environment ~ '^[a-z][a-z0-9_-]{0,31}$'),
    maintenance_window_id UUID REFERENCES maintenance_windows(id),
    max_per_day     INTEGER NOT NULL DEFAULT 10 CHECK (max_per_day BETWEEN 1 AND 1000),
    -- An autonomous policy waits until a second person approves it.
    status          TEXT NOT NULL CHECK (status IN ('waiting', 'active', 'rejected', 'disabled')),
    updated_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    updater_name    TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decider_name    TEXT,
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT action_policies_name_key UNIQUE (tenant_id, name),
    CHECK (mode <> 'autonomous' OR (action = 'service.restart' AND environment IS NOT NULL)),
    CHECK (mode <> 'autonomous' OR status <> 'active' OR decided_at IS NOT NULL)
);

-- Append-only, and without references: it stays readable after the user, the
-- host or the job is gone.
CREATE TABLE decisions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    action          TEXT NOT NULL CHECK (action IN
        ('patch.apply', 'service.restart', 'agent.update', 'exception.accept', 'policy.activate')),
    -- The patch job, restart request, agent release, exception or policy.
    subject_id      UUID NOT NULL,
    title           TEXT NOT NULL,
    risk            TEXT NOT NULL CHECK (risk IN ('medium', 'high')),
    outcome         TEXT NOT NULL CHECK (outcome IN ('approved', 'rejected')),
    -- person: somebody who did not ask for it, or the requester where the
    -- configuration allows that. policy: an approved policy. direct: an action
    -- that one person with the permission may start.
    basis           TEXT NOT NULL CHECK (basis IN ('person', 'policy', 'direct')),
    policy_id       UUID,
    -- What was approved for each host, by agent id: the digest of the package
    -- plan, the names of the services or the agent release.
    scope           JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(scope) = 'object'),
    reboot          BOOLEAN NOT NULL DEFAULT FALSE,
    requested_by    UUID,
    requester_name  TEXT NOT NULL,
    decided_by      UUID,
    decider_name    TEXT NOT NULL,
    comment         TEXT,
    decided_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((basis = 'policy') = (policy_id IS NOT NULL)),
    CHECK (basis <> 'policy' OR risk <> 'high')
);
CREATE INDEX decisions_tenant_idx ON decisions (tenant_id, decided_at DESC);
CREATE INDEX decisions_subject_idx ON decisions (subject_id, decided_at DESC);
CREATE INDEX decisions_policy_idx ON decisions (policy_id, decided_at) WHERE policy_id IS NOT NULL;

CREATE FUNCTION decisions_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'decisions are immutable';
END $$;
CREATE TRIGGER decisions_no_change BEFORE UPDATE OR DELETE ON decisions
    FOR EACH ROW EXECUTE FUNCTION decisions_immutable();

-- What was decided before this table existed.
INSERT INTO decisions (tenant_id, action, subject_id, title, risk, outcome, basis, scope, reboot,
    requested_by, requester_name, decided_by, decider_name, comment, decided_at)
SELECT j.tenant_id, 'patch.apply', j.id, j.name, 'high',
    CASE p.decision WHEN 'approve' THEN 'approved' ELSE 'rejected' END, 'person', p.plan_digests, p.reboot_authorized,
    j.created_by, c.username, p.user_id, u.username, p.comment, p.decided_at
FROM patch_approvals p JOIN patch_jobs j ON j.id = p.job_id
    JOIN users u ON u.id = p.user_id JOIN users c ON c.id = j.created_by;
INSERT INTO decisions (tenant_id, action, subject_id, title, risk, outcome, basis, scope,
    requested_by, requester_name, decided_by, decider_name, decided_at)
SELECT a.tenant_id, 'service.restart', r.id, a.hostname || ': ' || array_to_string(r.services, ', '), 'high',
    CASE r.status WHEN 'rejected' THEN 'rejected' ELSE 'approved' END, 'person',
    jsonb_build_object(a.id::text, r.services), r.requested_by, r.requester_name, r.decided_by, r.decider_name, r.decided_at
FROM service_restarts r JOIN agents a ON a.id = r.agent_id
WHERE r.decided_at IS NOT NULL AND r.decider_name IS NOT NULL;
INSERT INTO decisions (tenant_id, action, subject_id, title, risk, outcome, basis,
    requested_by, requester_name, decided_by, decider_name, comment, decided_at)
SELECT e.tenant_id, 'exception.accept', e.id, e.cve_id || ' on ' || e.scope_name, 'medium',
    CASE e.status WHEN 'rejected' THEN 'rejected' ELSE 'approved' END, 'person',
    e.requested_by, e.requester_name, e.decided_by, e.decider_name, e.decision_comment, e.decided_at
FROM vulnerability_exceptions e
WHERE e.decided_at IS NOT NULL AND e.decider_name IS NOT NULL AND e.status <> 'withdrawn';

-- A job that changes a host needs a decision that covers exactly that host
-- and that change. Jobs queued before this migration keep running.
ALTER TABLE agent_jobs ADD COLUMN decision_id UUID REFERENCES decisions(id);
CREATE FUNCTION agent_jobs_need_decision() RETURNS trigger LANGUAGE plpgsql AS $$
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
        END, FALSE)
    THEN
        RAISE EXCEPTION 'no decision covers this % job', NEW.kind
            USING ERRCODE = 'check_violation', CONSTRAINT = 'agent_jobs_need_decision';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER agent_jobs_need_decision BEFORE INSERT OR UPDATE OF agent_id, kind, operation, decision_id ON agent_jobs
    FOR EACH ROW EXECUTE FUNCTION agent_jobs_need_decision();

-- Why a request waits for a person although a policy covers the host.
ALTER TABLE service_restarts
    ADD COLUMN risk TEXT NOT NULL DEFAULT 'high' CHECK (risk IN ('medium', 'high')),
    ADD COLUMN policy_note TEXT;

ALTER TABLE action_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON action_policies USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON action_policies AS RESTRICTIVE USING (true) WITH CHECK (
    (group_id IS NULL OR EXISTS (SELECT 1 FROM host_groups p WHERE p.id = action_policies.group_id))
    AND (maintenance_window_id IS NULL
        OR EXISTS (SELECT 1 FROM maintenance_windows p WHERE p.id = action_policies.maintenance_window_id))
    AND (updated_by IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = action_policies.updated_by)));
ALTER TABLE decisions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON decisions USING (tenant_id = invoker_tenant_id());
DROP POLICY named_rows ON agent_jobs;
CREATE POLICY named_rows ON agent_jobs AS RESTRICTIVE USING (true) WITH CHECK (
    (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = agent_jobs.agent_id))
    AND (target_id IS NULL OR EXISTS (SELECT 1 FROM patch_job_targets p WHERE p.id = agent_jobs.target_id))
    AND (decision_id IS NULL OR EXISTS (SELECT 1 FROM decisions p WHERE p.id = agent_jobs.decision_id)));

INSERT INTO permissions (code, description) VALUES
    ('policies.read', 'View action policies and the record of decisions'),
    ('policies.write', 'Create, change and approve action policies');
INSERT INTO role_permissions (role_id, permission_code)
SELECT id, 'policies.read' FROM roles WHERE is_builtin
UNION ALL SELECT id, 'policies.write' FROM roles WHERE is_builtin AND name = 'administrator';

CREATE TRIGGER live_action_policies AFTER INSERT OR UPDATE OR DELETE ON action_policies
    FOR EACH ROW EXECUTE FUNCTION notify_live('patch_jobs');

SELECT invoker_grant_tenant_role();
