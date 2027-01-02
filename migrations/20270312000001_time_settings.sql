-- How times are written for people, and the time servers that the clock of
-- the Invoker server is compared with. Times are stored as before.

CREATE TABLE time_settings (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    timezone        TEXT NOT NULL DEFAULT 'Asia/Jakarta' CHECK (char_length(timezone) BETWEEN 1 AND 64),
    date_format     TEXT NOT NULL DEFAULT 'iso' CHECK (date_format IN ('iso', 'dmy', 'text')),
    hour12          BOOLEAN NOT NULL DEFAULT FALSE,
    -- system: the servers that the operating system uses.
    ntp_source      TEXT NOT NULL DEFAULT 'system' CHECK (ntp_source IN ('system', 'custom', 'off')),
    ntp_servers     TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(ntp_servers) <= 4),
    poll_minutes    INTEGER NOT NULL DEFAULT 5 CHECK (poll_minutes BETWEEN 1 AND 1440),
    -- A change or a person asks the workers to compare now.
    check_asked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ntp_source <> 'custom' OR cardinality(ntp_servers) > 0)
);
INSERT INTO time_settings DEFAULT VALUES;

-- The last comparison on each machine with a worker.
CREATE TABLE clock_checks (
    machine     TEXT PRIMARY KEY CHECK (char_length(machine) BETWEEN 1 AND 255),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Milliseconds that the clock is ahead; NULL when no server answered.
    offset_ms   DOUBLE PRECISION,
    answers     JSONB NOT NULL
);

-- Requests of customers read how to write times, and change neither.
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
    -- Shared by all customers and written by the worker or the operator only.
    REVOKE INSERT, UPDATE, DELETE ON advisory_packages, alert_scan_state, audit_forwarding, clock_checks,
        cve_history, cve_references, cves, module_lifecycle, os_lifecycle, permissions, server_release,
        time_settings, vendor_advisories FROM invoker_tenant;
END $$;

SELECT invoker_grant_tenant_role();
