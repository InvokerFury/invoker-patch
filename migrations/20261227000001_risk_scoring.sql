-- Sprint 5: platform risk score per finding and host context used by it.
-- Source scores (CVSS, EPSS, KEV, vendor severity) stay in their own
-- columns; these are the platform's derived prioritisation.

ALTER TABLE agents
    ADD COLUMN criticality       TEXT NOT NULL DEFAULT 'medium'
        CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    -- NULL: unknown.
    ADD COLUMN internet_exposed  BOOLEAN,
    ADD COLUMN max_risk_score    SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN risk_critical_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN risk_high_count   INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN sla_overdue_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE vulnerability_assessments
    ADD COLUMN risk_score   SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
    ADD COLUMN risk_level   TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    -- Itemised explanation: [{factor, points, detail}].
    ADD COLUMN risk_factors JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN sla_due_at   TIMESTAMPTZ;
CREATE INDEX vulnerability_assessments_open_risk_idx
    ON vulnerability_assessments (risk_score DESC) WHERE resolved_at IS NULL;
