-- Query speed. Found by timing every page with 1,000 hosts and 20 million rows, see
-- docs/operations/capacity.md.

-- A customer's rows, the newest first. The older indexes knew only the
-- customer, so every page of the audit log sorted all of it.
CREATE INDEX audit_logs_recent_idx ON audit_logs (tenant_id, occurred_at DESC, id DESC);
DROP INDEX audit_logs_tenant_idx;
CREATE INDEX alert_events_recent_idx ON alert_events (tenant_id, created_at DESC, id DESC);
DROP INDEX alert_events_tenant_idx;
CREATE INDEX notification_deliveries_recent_idx ON notification_deliveries (created_at DESC, id DESC);
-- The number of dead deliveries that each channel shows.
CREATE INDEX notification_deliveries_dead_idx ON notification_deliveries (channel_id) WHERE status = 'dead';
-- Jobs that a host has and did not answer yet: few rows, read by the worker
-- every few seconds and before a host gets its next job.
CREATE INDEX agent_jobs_delivered_idx ON agent_jobs (agent_id) WHERE status = 'delivered';

-- "IN" reads all rows of the parent table first. That is right for hosts, of
-- which there are few, but the parents of these tables have many rows, while
-- a request reads the children of a few. The meaning is the same.
ALTER POLICY tenant ON vulnerability_evidence USING (EXISTS (
    SELECT 1 FROM vulnerability_assessments p WHERE p.id = vulnerability_evidence.assessment_id));
ALTER POLICY tenant ON patch_transactions USING (EXISTS (
    SELECT 1 FROM patch_job_targets p WHERE p.id = patch_transactions.target_id));
ALTER POLICY tenant ON security_incident_events USING (EXISTS (
    SELECT 1 FROM security_incidents p WHERE p.id = security_incident_events.incident_id));
ALTER POLICY tenant ON security_incident_steps USING (EXISTS (
    SELECT 1 FROM security_incidents p WHERE p.id = security_incident_steps.incident_id));

-- Look the customer up once for each query instead of once for each event.
ALTER POLICY tenant ON security_events USING (tenant_id = (SELECT invoker_tenant_id()));

-- Versions before 0.7.0 did not record which keys belong to the database. An
-- empty entry says that there were some, so that a server without its files
-- stops at this upgrade already instead of making new ones.
INSERT INTO server_keys (kind, fingerprint)
SELECT 'agent_ca', '' WHERE EXISTS (SELECT 1 FROM agent_certificates)
UNION ALL
SELECT 'secrets', '' WHERE EXISTS (SELECT 1 FROM notification_channels WHERE secret IS NOT NULL)
    OR EXISTS (SELECT 1 FROM integrations WHERE secret IS NOT NULL)
    OR EXISTS (SELECT 1 FROM user_totp)
    OR EXISTS (SELECT 1 FROM outbound_proxy WHERE password IS NOT NULL)
ON CONFLICT DO NOTHING;
