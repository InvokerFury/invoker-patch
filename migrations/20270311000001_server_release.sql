-- The newest published release of this platform, as the worker last saw it.
-- One row at most, shared by all customers.

CREATE TABLE server_release (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    version         TEXT NOT NULL CHECK (version ~ '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$'),
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Written by the worker only.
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
        cve_references, cves, module_lifecycle, os_lifecycle, permissions, server_release,
        vendor_advisories FROM invoker_tenant;
END $$;

SELECT invoker_grant_tenant_role();
