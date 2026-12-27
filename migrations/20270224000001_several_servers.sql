-- Several API processes on one database: limits of guesses that they share,
-- and a record of the keys that all of them must have.

-- Guesses of passwords and codes. An open one counts too, for a short time:
-- its outcome is not known yet. The key is a digest, because people type
-- passwords into the field for the name.
CREATE TABLE login_attempts (
    id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key_hash BYTEA NOT NULL CHECK (octet_length(key_hash) = 32),
    at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    wrong    BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX login_attempts_key_idx ON login_attempts (key_hash, at);
CREATE INDEX login_attempts_at_idx ON login_attempts (at);

-- Which keys belong to this database. The keys are files of the server; only
-- their public fingerprints are here.
CREATE TABLE server_keys (
    kind        TEXT PRIMARY KEY CHECK (kind IN ('agent_ca', 'secrets')),
    fingerprint TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Neither is for customers.
CREATE OR REPLACE FUNCTION invoker_grant_tenant_role() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'invoker_tenant') THEN
        RETURN;
    END IF;
    GRANT USAGE ON SCHEMA public TO invoker_tenant;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO invoker_tenant;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO invoker_tenant;
    REVOKE ALL ON audit_outbox, _sqlx_migrations, login_attempts, server_keys FROM invoker_tenant;
    REVOKE INSERT, UPDATE, DELETE ON tenants FROM invoker_tenant;
    REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM invoker_tenant;
    -- Shared by all customers and written by the worker only.
    REVOKE INSERT, UPDATE, DELETE ON advisory_packages, alert_scan_state, audit_forwarding, cve_history,
        cve_references, cves, module_lifecycle, os_lifecycle, permissions, vendor_advisories FROM invoker_tenant;
END $$;

SELECT invoker_grant_tenant_role();
