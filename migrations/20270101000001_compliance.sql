-- Sprint 8: patch compliance history. One row per host per UTC day,
-- refreshed through the day by the worker; the fleet, group and
-- environment trends are aggregated from it. Kept for
-- retention.compliance_days.

CREATE TABLE host_compliance_daily (
    day              DATE NOT NULL,
    agent_id         UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    -- No open finding past its SLA target (and the host was assessed).
    compliant        BOOLEAN NOT NULL,
    assessed         BOOLEAN NOT NULL,
    open_findings    INTEGER NOT NULL,
    overdue_findings INTEGER NOT NULL,
    risk_critical    INTEGER NOT NULL,
    risk_high        INTEGER NOT NULL,
    kev_findings     INTEGER NOT NULL,
    reboot_required  BOOLEAN NOT NULL,
    captured_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (day, agent_id)
);
CREATE INDEX host_compliance_daily_agent_idx ON host_compliance_daily (agent_id, day);

-- Remediation-time reports read resolved findings by resolution date.
CREATE INDEX IF NOT EXISTS vulnerability_assessments_open_sla_idx
    ON vulnerability_assessments (sla_due_at) WHERE resolved_at IS NULL;
