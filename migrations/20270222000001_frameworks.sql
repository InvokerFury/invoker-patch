-- Security frameworks: what was judged about each control, the evidence for
-- it, and what has to be done. The controls themselves are in the
-- code (crates/compliance). See docs/architecture/adr/0019-frameworks.md.

-- A control without a row is not assessed.
CREATE TABLE framework_controls (
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    framework       TEXT NOT NULL CHECK (framework IN ('pci_dss', 'iso_27001')),
    -- Version of the catalogue: another one starts with its own rows.
    version         TEXT NOT NULL,
    control         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('not_assessed', 'not_applicable', 'not_implemented', 'partial',
        'implemented', 'needs_review')),
    -- How it is met, or why it does not apply.
    statement       TEXT NOT NULL DEFAULT '' CHECK (char_length(statement) <= 4000),
    plan            TEXT NOT NULL DEFAULT '' CHECK (char_length(plan) <= 4000),
    owner_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    tested_on       DATE,
    review_on       DATE,
    -- Who judged, and who else agreed that it does not apply.
    judge_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    judge_name      TEXT NOT NULL,
    judged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    approver_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    approver_name   TEXT,
    approved_at     TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, framework, version, control),
    CHECK (status <> 'not_applicable' OR char_length(btrim(statement)) >= 10),
    CHECK (status = 'not_applicable' OR approved_at IS NULL),
    CHECK ((approved_at IS NULL) = (approver_name IS NULL))
);
CREATE INDEX framework_controls_review_idx ON framework_controls (tenant_id, review_on) WHERE review_on IS NOT NULL;

-- Every judgement, for good. Rows come from the trigger only.
CREATE TABLE framework_control_history (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id),
    framework       TEXT NOT NULL,
    version         TEXT NOT NULL,
    control         TEXT NOT NULL,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          TEXT NOT NULL,
    statement       TEXT NOT NULL,
    actor_name      TEXT NOT NULL,
    approved        BOOLEAN NOT NULL
);
CREATE INDEX framework_control_history_idx
    ON framework_control_history (tenant_id, framework, version, control, id DESC);

-- What shows that a control is met. The content never changes: another state
-- of things is another piece of evidence.
CREATE TABLE evidence (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    title           TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    -- Shown by a system, by the organization, or by somebody from outside.
    kind            TEXT NOT NULL CHECK (kind IN ('technical', 'organizational', 'external')),
    -- NULL: added by a person.
    collector       TEXT,
    note            TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 4000),
    link            TEXT CHECK (char_length(link) <= 1000),
    -- What the platform measured, or a file.
    facts           JSONB,
    file_name       TEXT CHECK (char_length(file_name) BETWEEN 1 AND 200),
    file            BYTEA CHECK (octet_length(file) BETWEEN 1 AND 10485760),
    -- SHA-256 over all of the above, collected_at and expires_on, in
    -- hexadecimal.
    digest          TEXT NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    collected_at    TIMESTAMPTZ NOT NULL,
    expires_on      DATE NOT NULL,
    -- Seen by those who may change frameworks only.
    restricted      BOOLEAN NOT NULL DEFAULT false,
    owner_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    creator_id      UUID REFERENCES users(id) ON DELETE SET NULL,
    creator_name    TEXT NOT NULL,
    review          TEXT CHECK (review IN ('accepted', 'rejected')),
    reviewer_name   TEXT,
    reviewed_at     TIMESTAMPTZ,
    CHECK ((file IS NULL) = (file_name IS NULL)),
    CHECK ((review IS NULL) = (reviewed_at IS NULL) AND (review IS NULL) = (reviewer_name IS NULL))
);
CREATE INDEX evidence_list_idx ON evidence (tenant_id, collected_at DESC);
CREATE INDEX evidence_collector_idx ON evidence (tenant_id, collector, collected_at DESC) WHERE collector IS NOT NULL;

CREATE TABLE evidence_controls (
    evidence_id     UUID NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    framework       TEXT NOT NULL,
    version         TEXT NOT NULL,
    control         TEXT NOT NULL,
    PRIMARY KEY (evidence_id, framework, version, control)
);
CREATE INDEX evidence_controls_control_idx ON evidence_controls (framework, version, control);

-- What is missing for a control, and who does it until when.
CREATE TABLE framework_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    framework       TEXT NOT NULL CHECK (framework IN ('pci_dss', 'iso_27001')),
    version         TEXT NOT NULL,
    control         TEXT NOT NULL,
    title           TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    -- What to do about it.
    plan            TEXT NOT NULL DEFAULT '' CHECK (char_length(plan) <= 4000),
    owner_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    due_on          DATE,
    creator_name    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- What was done. Set when it is resolved.
    resolution      TEXT CHECK (char_length(resolution) BETWEEN 1 AND 4000),
    resolver_name   TEXT,
    resolved_at     TIMESTAMPTZ,
    CHECK ((resolved_at IS NULL) = (resolution IS NULL) AND (resolved_at IS NULL) = (resolver_name IS NULL))
);
CREATE INDEX framework_findings_idx ON framework_findings (tenant_id, framework, version, control);

CREATE FUNCTION evidence_content_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.tenant_id, NEW.title, NEW.kind, NEW.collector, NEW.note, NEW.link, NEW.facts, NEW.file_name,
        NEW.file, NEW.digest, NEW.collected_at, NEW.expires_on, NEW.restricted, NEW.creator_name)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.title, OLD.kind, OLD.collector, OLD.note, OLD.link, OLD.facts, OLD.file_name,
        OLD.file, OLD.digest, OLD.collected_at, OLD.expires_on, OLD.restricted, OLD.creator_name) THEN
        RAISE EXCEPTION 'the content of evidence is immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER evidence_no_change BEFORE UPDATE ON evidence
    FOR EACH ROW EXECUTE FUNCTION evidence_content_immutable();

CREATE FUNCTION framework_control_keep() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR (NEW.status, NEW.statement, NEW.tested_on, NEW.review_on, NEW.approved_at)
        IS DISTINCT FROM (OLD.status, OLD.statement, OLD.tested_on, OLD.review_on, OLD.approved_at) THEN
        INSERT INTO framework_control_history
            (tenant_id, framework, version, control, status, statement, actor_name, approved)
        VALUES (NEW.tenant_id, NEW.framework, NEW.version, NEW.control, NEW.status, NEW.statement,
            COALESCE(NEW.approver_name, NEW.judge_name), NEW.approved_at IS NOT NULL);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER framework_controls_keep AFTER INSERT OR UPDATE ON framework_controls
    FOR EACH ROW EXECUTE FUNCTION framework_control_keep();
CREATE FUNCTION framework_control_history_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the history of a control is immutable';
END $$;
CREATE TRIGGER framework_control_history_no_change BEFORE UPDATE OR DELETE ON framework_control_history
    FOR EACH ROW EXECUTE FUNCTION framework_control_history_immutable();

ALTER TABLE framework_controls ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON framework_controls USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON framework_controls AS RESTRICTIVE USING (true) WITH CHECK (
    (owner_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = framework_controls.owner_id))
    AND (judge_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = framework_controls.judge_id))
    AND (approver_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = framework_controls.approver_id)));
ALTER TABLE framework_control_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON framework_control_history USING (tenant_id = invoker_tenant_id());
ALTER TABLE framework_findings ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON framework_findings USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON framework_findings AS RESTRICTIVE USING (true) WITH CHECK (
    (owner_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = framework_findings.owner_id)));
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON evidence USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON evidence AS RESTRICTIVE USING (true) WITH CHECK (
    (owner_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = evidence.owner_id))
    AND (creator_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = evidence.creator_id)));
ALTER TABLE evidence_controls ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON evidence_controls USING (evidence_id IN (SELECT p.id FROM evidence p))
    WITH CHECK (EXISTS (SELECT 1 FROM evidence p WHERE p.id = evidence_controls.evidence_id));

-- The assessment of a framework can be sent as a report.
ALTER TABLE report_schedules DROP CONSTRAINT report_schedules_kind_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_kind_check
    CHECK (kind IN ('vulnerabilities', 'compliance', 'patches', 'inventory', 'benchmark', 'pci_dss', 'iso_27001'));

INSERT INTO permissions (code, description) VALUES
    ('frameworks.write', 'Judge controls of security frameworks, and manage evidence for them');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, 'frameworks.write' FROM roles r WHERE r.is_builtin AND r.name IN ('administrator', 'security_analyst');

SELECT invoker_grant_tenant_role();
