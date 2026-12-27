-- Risk register: what could go wrong, how bad it is, and what is done about
-- it. See docs/architecture/adr/0020-risk-register.md.

CREATE TABLE risks (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    number              INTEGER NOT NULL,
    title               TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    asset               TEXT NOT NULL CHECK (char_length(asset) BETWEEN 1 AND 200),
    threat              TEXT NOT NULL CHECK (char_length(threat) BETWEEN 1 AND 2000),
    vulnerability       TEXT NOT NULL DEFAULT '' CHECK (char_length(vulnerability) <= 2000),
    -- 1 to 5, before any measure.
    likelihood          SMALLINT NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact              SMALLINT NOT NULL CHECK (impact BETWEEN 1 AND 5),
    -- What is already done about it, and what is left with that.
    measures            TEXT NOT NULL DEFAULT '' CHECK (char_length(measures) <= 4000),
    residual_likelihood SMALLINT CHECK (residual_likelihood BETWEEN 1 AND likelihood),
    residual_impact     SMALLINT CHECK (residual_impact BETWEEN 1 AND impact),
    -- NULL: nobody has decided yet.
    treatment           TEXT CHECK (treatment IN ('mitigate', 'avoid', 'transfer', 'accept')),
    reason              TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 4000),
    plan                TEXT NOT NULL DEFAULT '' CHECK (char_length(plan) <= 4000),
    owner_id            UUID REFERENCES users(id) ON DELETE SET NULL,
    review_on           DATE,
    creator_name        TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Who last rated or decided, and who else agreed to accept it.
    judge_id            UUID REFERENCES users(id) ON DELETE SET NULL,
    judge_name          TEXT NOT NULL,
    judged_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Everybody who worked on the decision to accept it. None of them can be
    -- the second person.
    deciders            UUID[] NOT NULL DEFAULT '{}',
    approver_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    approver_name       TEXT,
    approved_at         TIMESTAMPTZ,
    -- Why it is no risk any more.
    closed_reason       TEXT CHECK (char_length(closed_reason) BETWEEN 1 AND 4000),
    closed_at           TIMESTAMPTZ,
    CONSTRAINT risks_number_key UNIQUE (tenant_id, number),
    CHECK ((residual_likelihood IS NULL) = (residual_impact IS NULL)),
    CHECK (treatment IS DISTINCT FROM 'accept' OR (char_length(btrim(reason)) >= 10 AND review_on IS NOT NULL)),
    CHECK (approved_at IS NULL OR treatment IS NOT DISTINCT FROM 'accept'),
    CHECK ((approved_at IS NULL) = (approver_name IS NULL)),
    CHECK ((closed_at IS NULL) = (closed_reason IS NULL))
);

-- The controls that treat a risk.
CREATE TABLE risk_controls (
    risk_id         UUID NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
    framework       TEXT NOT NULL,
    version         TEXT NOT NULL,
    control         TEXT NOT NULL,
    PRIMARY KEY (risk_id, framework, version, control)
);
CREATE INDEX risk_controls_control_idx ON risk_controls (framework, version, control);

-- Every rating and decision, for good. Rows come from the trigger only.
CREATE TABLE risk_history (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id),
    risk_id             UUID NOT NULL,
    at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_name          TEXT NOT NULL,
    approved            BOOLEAN NOT NULL,
    -- The whole entry as it was then.
    entry               JSONB NOT NULL
);
CREATE INDEX risk_history_idx ON risk_history (tenant_id, risk_id, id DESC);

CREATE FUNCTION risk_keep() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR (NEW.judged_at, NEW.approved_at) IS DISTINCT FROM (OLD.judged_at, OLD.approved_at) THEN
        INSERT INTO risk_history (tenant_id, risk_id, actor_name, approved, entry)
        VALUES (NEW.tenant_id, NEW.id, COALESCE(NEW.approver_name, NEW.judge_name), NEW.approved_at IS NOT NULL,
            jsonb_build_object('title', NEW.title, 'asset', NEW.asset, 'threat', NEW.threat,
                'vulnerability', NEW.vulnerability, 'likelihood', NEW.likelihood, 'impact', NEW.impact,
                'measures', NEW.measures, 'residual_likelihood', NEW.residual_likelihood,
                'residual_impact', NEW.residual_impact, 'treatment', NEW.treatment, 'reason', NEW.reason,
                'review_on', NEW.review_on, 'closed_reason', NEW.closed_reason));
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER risks_keep AFTER INSERT OR UPDATE ON risks FOR EACH ROW EXECUTE FUNCTION risk_keep();
CREATE FUNCTION risk_history_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the history of a risk is immutable';
END $$;
CREATE TRIGGER risk_history_no_change BEFORE UPDATE OR DELETE ON risk_history
    FOR EACH ROW EXECUTE FUNCTION risk_history_immutable();

ALTER TABLE risks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON risks USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON risks AS RESTRICTIVE USING (true) WITH CHECK (
    (owner_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = risks.owner_id))
    AND (judge_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = risks.judge_id))
    AND (approver_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = risks.approver_id)));
ALTER TABLE risk_controls ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON risk_controls USING (risk_id IN (SELECT p.id FROM risks p))
    WITH CHECK (EXISTS (SELECT 1 FROM risks p WHERE p.id = risk_controls.risk_id));
ALTER TABLE risk_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON risk_history USING (tenant_id = invoker_tenant_id());

ALTER TABLE report_schedules DROP CONSTRAINT report_schedules_kind_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_kind_check
    CHECK (kind IN ('vulnerabilities', 'compliance', 'patches', 'inventory', 'benchmark', 'pci_dss', 'iso_27001', 'risks'));

SELECT invoker_grant_tenant_role();
