-- A triage is a run of the AI about one security incident. It suggests what the
-- incident is; only a person decides. See docs/architecture/adr/0017-incident-triage.md.

ALTER TABLE ai_runs DROP CONSTRAINT ai_runs_kind_check;
ALTER TABLE ai_runs
    ADD CONSTRAINT ai_runs_kind_check CHECK (kind IN ('question', 'diagnosis', 'triage')),
    ADD COLUMN incident_id UUID REFERENCES security_incidents(id) ON DELETE CASCADE,
    -- {"verdict", "leaning", "why", "confidence", "facts", ...}; the summary is the answer.
    ADD COLUMN triage JSONB CHECK (jsonb_typeof(triage) = 'object'),
    ADD CONSTRAINT ai_runs_incident_check CHECK ((kind = 'triage') = (incident_id IS NOT NULL));
CREATE INDEX ai_runs_incident_idx ON ai_runs (incident_id, created_at DESC) WHERE incident_id IS NOT NULL;
-- Two at a time would only cost twice.
CREATE UNIQUE INDEX ai_runs_one_triage_idx ON ai_runs (incident_id) WHERE status IN ('waiting', 'running');

DROP POLICY named_rows ON ai_runs;
CREATE POLICY named_rows ON ai_runs AS RESTRICTIVE USING (true) WITH CHECK (
    EXISTS (SELECT 1 FROM users p WHERE p.id = ai_runs.user_id)
    AND (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = ai_runs.agent_id))
    AND (alert_id IS NULL OR EXISTS (SELECT 1 FROM alert_events p WHERE p.id = ai_runs.alert_id))
    AND (incident_id IS NULL OR EXISTS (SELECT 1 FROM security_incidents p WHERE p.id = ai_runs.incident_id)));

ALTER TABLE security_incident_steps DROP CONSTRAINT security_incident_steps_kind_check;
ALTER TABLE security_incident_steps ADD CONSTRAINT security_incident_steps_kind_check
    CHECK (kind IN ('opened', 'severity', 'status', 'assigned', 'comment', 'closed', 'reopened', 'triage'));
