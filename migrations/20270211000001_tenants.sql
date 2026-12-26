-- Customers of one installation. Everything that exists belongs to the first
-- one. See docs/architecture/adr/0010-tenants.md.

CREATE TABLE tenants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_name_uq ON tenants (lower(name));
INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-000000000001', 'Default');

-- The customer of the request that uses this connection; NULL without one.
CREATE FUNCTION invoker_tenant_id() RETURNS UUID LANGUAGE sql STABLE PARALLEL SAFE AS
    $$ SELECT NULLIF(current_setting('invoker.tenant', true), '')::uuid $$;

-- Owned directly. A constant default first: it does not rewrite the table.
DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['users', 'roles', 'agents', 'enrollment_tokens', 'host_groups', 'alert_rules',
        'alert_events', 'notification_channels', 'maintenance_windows', 'patch_jobs', 'patch_schedules',
        'report_schedules', 'integrations', 'vulnerability_exceptions', 'audit_logs', 'fleet_package_history',
        'operating_systems']
    LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN tenant_id UUID %s DEFAULT %L REFERENCES tenants(id)',
            t, CASE WHEN t = 'roles' THEN '' ELSE 'NOT NULL' END, '00000000-0000-0000-0000-000000000001');
        EXECUTE format('ALTER TABLE %I ALTER COLUMN tenant_id SET DEFAULT COALESCE(invoker_tenant_id(), %L::uuid)',
            t, '00000000-0000-0000-0000-000000000001');
        EXECUTE format('CREATE INDEX %I ON %I (tenant_id)', t || '_tenant_idx', t);
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        IF t <> 'roles' THEN
            EXECUTE format('CREATE POLICY tenant ON %I USING (tenant_id = invoker_tenant_id())', t);
        END IF;
    END LOOP;
END $$;

-- Built-in roles belong to nobody and are the same for everybody.
UPDATE roles SET tenant_id = NULL WHERE is_builtin;
ALTER TABLE roles ADD CONSTRAINT roles_tenant_check CHECK (is_builtin = (tenant_id IS NULL));
CREATE POLICY tenant ON roles USING (tenant_id = invoker_tenant_id());
CREATE POLICY builtin ON roles FOR SELECT USING (tenant_id IS NULL);

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON tenants FOR SELECT USING (id = invoker_tenant_id());

INSERT INTO permissions (code, description) VALUES
    ('tenants.write', 'Add, rename and pause the customers of the installation');
INSERT INTO role_permissions (role_id, permission_code)
SELECT id, 'tenants.write' FROM roles WHERE is_builtin AND name = 'administrator';

-- Owned through another table: a row is visible when that one is. The
-- subquery obeys the policy of the table it reads. Reading uses IN, which
-- collects the parents once for many rows; writing uses EXISTS, which looks up
-- the one parent of a row.
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('agent_certificates', 'agent_id', 'agents'), ('agent_jobs', 'agent_id', 'agents'),
        ('benchmark_rules', 'agent_id', 'agents'), ('benchmark_scans', 'agent_id', 'agents'),
        ('host_compliance_daily', 'agent_id', 'agents'), ('host_containers', 'agent_id', 'agents'),
        ('host_images', 'agent_id', 'agents'), ('host_services', 'agent_id', 'agents'),
        ('host_metrics', 'agent_id', 'agents'), ('host_metrics_hourly', 'agent_id', 'agents'),
        ('host_metrics_latest', 'agent_id', 'agents'), ('host_filesystem_daily', 'agent_id', 'agents'),
        ('host_filesystem_forecast', 'agent_id', 'agents'), ('package_inventory', 'agent_id', 'agents'),
        ('package_inventory_history', 'agent_id', 'agents'), ('package_updates', 'agent_id', 'agents'),
        ('repositories', 'agent_id', 'agents'), ('service_restarts', 'agent_id', 'agents'),
        ('vulnerability_assessments', 'agent_id', 'agents'),
        ('vulnerability_evidence', 'assessment_id', 'vulnerability_assessments'),
        ('host_group_members', 'group_id', 'host_groups'),
        ('sessions', 'user_id', 'users'), ('api_tokens', 'user_id', 'users'), ('user_roles', 'user_id', 'users'),
        ('user_identities', 'user_id', 'users'), ('user_totp', 'user_id', 'users'),
        ('user_recovery_codes', 'user_id', 'users'), ('user_host_groups', 'user_id', 'users'),
        ('alert_reads', 'alert_id', 'alert_events'), ('notification_deliveries', 'event_id', 'alert_events'),
        ('notification_tickets', 'channel_id', 'notification_channels'),
        ('integration_hosts', 'integration_id', 'integrations'),
        ('integration_events', 'integration_id', 'integrations'),
        ('patch_job_targets', 'job_id', 'patch_jobs'), ('patch_approvals', 'job_id', 'patch_jobs'),
        ('patch_transactions', 'target_id', 'patch_job_targets')
    ) AS v(child, col, parent)
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.child);
        EXECUTE format('CREATE POLICY tenant ON %1$I USING (%2$I IN (SELECT p.id FROM %3$I p)) '
            'WITH CHECK (EXISTS (SELECT 1 FROM %3$I p WHERE p.id = %1$I.%2$I))', r.child, r.col, r.parent);
    END LOOP;
END $$;

-- What a built-in role allows can be read by everybody and changed by nobody.
ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON role_permissions USING (EXISTS (SELECT 1 FROM roles r
    WHERE r.id = role_permissions.role_id AND r.tenant_id = invoker_tenant_id()));
CREATE POLICY builtin ON role_permissions FOR SELECT USING (EXISTS (SELECT 1 FROM roles r
    WHERE r.id = role_permissions.role_id AND r.tenant_id IS NULL));

-- A foreign key does not look at policies. So a row may only name rows that
-- its customer can see: no group with a host of another customer.
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN
        SELECT c.conrelid::regclass AS child, string_agg(format(
            '(%1$s.%2$I IS NULL OR EXISTS (SELECT 1 FROM %3$s p WHERE p.id = %1$s.%2$I))',
            c.conrelid::regclass, a.attname, c.confrelid::regclass), ' AND ' ORDER BY a.attname) AS checks
        FROM pg_constraint c
        JOIN pg_class child ON child.oid = c.conrelid AND child.relrowsecurity
        JOIN pg_class parent ON parent.oid = c.confrelid AND parent.relrowsecurity
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
        WHERE c.contype = 'f' AND c.conparentid = 0 AND c.conrelid <> c.confrelid
          AND c.confrelid <> 'tenants'::regclass AND c.connamespace = 'public'::regnamespace
        GROUP BY c.conrelid
        -- One reference is the one that the first policy follows.
        HAVING count(*) > 1 OR EXISTS (SELECT 1 FROM pg_attribute t
            WHERE t.attrelid = c.conrelid AND t.attname = 'tenant_id' AND NOT t.attisdropped)
    LOOP
        EXECUTE format('CREATE POLICY named_rows ON %s AS RESTRICTIVE USING (true) WITH CHECK (%s)', r.child, r.checks);
    END LOOP;
END $$;

-- Names, machines and open alerts are unique per customer.
ALTER TABLE alert_rules DROP CONSTRAINT alert_rules_name_key,
    ADD CONSTRAINT alert_rules_name_key UNIQUE (tenant_id, name);
ALTER TABLE maintenance_windows DROP CONSTRAINT maintenance_windows_name_key,
    ADD CONSTRAINT maintenance_windows_name_key UNIQUE (tenant_id, name);
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_name_key,
    ADD CONSTRAINT notification_channels_name_key UNIQUE (tenant_id, name);
ALTER TABLE patch_schedules DROP CONSTRAINT patch_schedules_name_key,
    ADD CONSTRAINT patch_schedules_name_key UNIQUE (tenant_id, name);
ALTER TABLE report_schedules DROP CONSTRAINT report_schedules_name_key,
    ADD CONSTRAINT report_schedules_name_key UNIQUE (tenant_id, name);
DROP INDEX roles_name_uq;
CREATE UNIQUE INDEX roles_name_uq ON roles (tenant_id, name) NULLS NOT DISTINCT;
DROP INDEX host_groups_name_key;
CREATE UNIQUE INDEX host_groups_name_key ON host_groups (tenant_id, lower(name));
DROP INDEX integrations_name_key;
CREATE UNIQUE INDEX integrations_name_key ON integrations (tenant_id, lower(name));
DROP INDEX agents_machine_id_uq;
CREATE UNIQUE INDEX agents_machine_id_uq ON agents (tenant_id, machine_id);
-- Hosts report the name of their system, so customers do not share it.
ALTER TABLE operating_systems DROP CONSTRAINT operating_systems_distro_id_version_id_key,
    ADD CONSTRAINT operating_systems_distro_id_version_id_key UNIQUE (tenant_id, distro_id, version_id);
DROP INDEX vulnerability_exceptions_live_idx;
CREATE UNIQUE INDEX vulnerability_exceptions_live_idx ON vulnerability_exceptions
    (tenant_id, cve_id, COALESCE(package, ''), scope, COALESCE(agent_id, group_id, '00000000-0000-0000-0000-000000000000'), status)
    WHERE status IN ('requested', 'approved') AND (scope = 'all' OR agent_id IS NOT NULL OR group_id IS NOT NULL);
DROP INDEX alert_events_open_dedup_idx;
CREATE UNIQUE INDEX alert_events_open_dedup_idx ON alert_events (tenant_id, dedup_key)
    WHERE state <> 'resolved' AND recovery_of IS NULL;

-- One package trend per customer.
ALTER TABLE fleet_package_history DROP CONSTRAINT fleet_package_history_pkey,
    ADD PRIMARY KEY (tenant_id, captured_hour);
DROP INDEX fleet_package_history_tenant_idx;

-- What hosts say about advisories. It was stored with the advisories of the
-- vendors, where a host of one customer could change the severity for all.
CREATE TABLE reported_advisories (
    tenant_id     UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    id            TEXT NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
    kind          TEXT NOT NULL CHECK (kind IN ('security', 'bugfix', 'enhancement', 'unknown')),
    severity      TEXT CHECK (severity IN ('critical', 'important', 'moderate', 'low')),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
ALTER TABLE reported_advisories ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON reported_advisories USING (tenant_id = invoker_tenant_id());
INSERT INTO reported_advisories (id, kind, severity, first_seen_at, last_seen_at)
SELECT id, kind, severity, first_seen_at, last_seen_at FROM vendor_advisories WHERE source = 'agent';
DELETE FROM vendor_advisories WHERE source = 'agent';

-- The audit trigger also writes to the queue of the platform's forwarding,
-- which no customer may read.
ALTER FUNCTION audit_logs_forward() SECURITY DEFINER SET search_path = public, pg_temp;

-- Requests of a customer run as this role, for which the policies count. The
-- owner of the tables, which the worker and the tools use, is not limited.
-- A migration that adds a table ends with SELECT invoker_grant_tenant_role().
-- Default privileges would do that too, but a dump with them can only be
-- restored by a user of the same name. The program calls the function again
-- when the role was only created later.
CREATE FUNCTION invoker_grant_tenant_role() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'invoker_tenant') THEN
        RETURN;
    END IF;
    GRANT USAGE ON SCHEMA public TO invoker_tenant;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO invoker_tenant;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO invoker_tenant;
    REVOKE ALL ON audit_outbox, _sqlx_migrations FROM invoker_tenant;
    REVOKE INSERT, UPDATE, DELETE ON tenants FROM invoker_tenant;
    REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM invoker_tenant;
    -- Shared by all customers and written by the worker only.
    REVOKE INSERT, UPDATE, DELETE ON advisory_packages, alert_scan_state, audit_forwarding, cve_history,
        cve_references, cves, module_lifecycle, os_lifecycle, permissions, vendor_advisories FROM invoker_tenant;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'invoker_tenant') THEN
        BEGIN
            CREATE ROLE invoker_tenant NOLOGIN;
        EXCEPTION
            -- Another database of the server is migrated at the same time.
            WHEN duplicate_object OR unique_violation THEN NULL;
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'role invoker_tenant is missing: more than one customer needs it';
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'invoker_tenant') THEN
        RETURN;
    END IF;
    PERFORM invoker_grant_tenant_role();
    -- Being the creator of a role is not enough to switch to it.
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        BEGIN
            EXECUTE format('GRANT invoker_tenant TO %I', current_user);
        EXCEPTION WHEN insufficient_privilege OR undefined_object THEN
            RAISE NOTICE 'role invoker_tenant is not granted to %', current_user;
        END;
    END IF;
END $$;
