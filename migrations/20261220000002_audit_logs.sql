-- Sprint 1: append-only audit log.
--
-- Retention: rows older than the configured retention period are removed by
-- the maintenance job (see docs/operations/retention.md). The BRIN index keeps
-- time-range scans cheap on a large append-only table.

CREATE TABLE audit_logs (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type   TEXT NOT NULL CHECK (actor_type IN ('user', 'api_token', 'agent', 'system')),
    actor_id     UUID,
    actor_name   TEXT,
    action       TEXT NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_.]+$'),
    target_type  TEXT,
    target_id    TEXT,
    outcome      TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    client_ip    INET,
    request_id   TEXT,
    details      JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_logs_occurred_brin ON audit_logs USING brin (occurred_at);
CREATE INDEX audit_logs_actor_idx ON audit_logs (actor_id, occurred_at DESC);
CREATE INDEX audit_logs_action_idx ON audit_logs (action, occurred_at DESC);
CREATE INDEX audit_logs_target_idx ON audit_logs (target_type, target_id);

-- Audit rows are immutable: block UPDATE. DELETE is allowed only for retention.
CREATE FUNCTION audit_logs_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs rows are immutable';
END;
$$;
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
