-- A diagnosis is a run of the AI about one host, with a result that keeps
-- facts, possible causes and advice apart.

ALTER TABLE ai_runs
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'question' CHECK (kind IN ('question', 'diagnosis')),
    -- What a diagnosis is about. NULL for a question, and after the host or the alert is gone.
    ADD COLUMN agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
    ADD COLUMN alert_id BIGINT REFERENCES alert_events(id) ON DELETE SET NULL,
    -- {"facts", "causes", "unknown", "advice", "unproven"}; the summary is the answer.
    ADD COLUMN diagnosis JSONB CHECK (jsonb_typeof(diagnosis) = 'object');
CREATE INDEX ai_runs_agent_idx ON ai_runs (agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX ai_runs_alert_idx ON ai_runs (alert_id) WHERE alert_id IS NOT NULL;

DROP POLICY named_rows ON ai_runs;
CREATE POLICY named_rows ON ai_runs AS RESTRICTIVE USING (true) WITH CHECK (
    EXISTS (SELECT 1 FROM users p WHERE p.id = ai_runs.user_id)
    AND (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = ai_runs.agent_id))
    AND (alert_id IS NULL OR EXISTS (SELECT 1 FROM alert_events p WHERE p.id = ai_runs.alert_id)));

SELECT invoker_grant_tenant_role();
