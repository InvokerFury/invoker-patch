-- Security events in one format, whatever sent them. See
-- docs/architecture/adr/0014-security-event-store.md.

-- What sends events: a webhook with a token, addresses that send syslog, or
-- a Wazuh integration.
CREATE TABLE security_sources (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name               TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    kind               TEXT NOT NULL CHECK (kind IN ('webhook', 'syslog', 'integration')),
    -- How the events of a webhook are written.
    format             TEXT CHECK (format IN ('json', 'wazuh', 'suricata')),
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    -- SHA-256 of the token of a webhook.
    token_hash         TEXT UNIQUE CHECK (length(token_hash) = 64),
    -- Networks that send syslog.
    senders            CIDR[] NOT NULL DEFAULT '{}' CHECK (cardinality(senders) <= 50),
    -- For syslog times without an offset.
    utc_offset_minutes INTEGER NOT NULL DEFAULT 0 CHECK (utc_offset_minutes BETWEEN -840 AND 840),
    integration_id     UUID UNIQUE REFERENCES integrations(id) ON DELETE SET NULL,
    stored             BIGINT NOT NULL DEFAULT 0,
    duplicates         BIGINT NOT NULL DEFAULT 0,
    refused            BIGINT NOT NULL DEFAULT 0,
    last_event_at      TIMESTAMPTZ,
    last_error         TEXT CHECK (char_length(last_error) <= 500),
    last_error_at      TIMESTAMPTZ,
    created_by         UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Its events stay and keep its name.
    deleted_at         TIMESTAMPTZ,
    CHECK ((kind = 'webhook') = (format IS NOT NULL)),
    CHECK (kind = 'webhook' OR token_hash IS NULL),
    CHECK (kind = 'syslog' OR senders = '{}')
);
CREATE UNIQUE INDEX security_sources_name_key ON security_sources (tenant_id, lower(name)) WHERE deleted_at IS NULL;

-- One partition for each UTC day, as for the metrics. No unique index on the
-- id: it holds the time of the event, which finds the partition.
CREATE TABLE security_events (
    id               UUID NOT NULL,
    tenant_id        UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    source_id        UUID NOT NULL REFERENCES security_sources(id),
    -- Recognises an event that is sent again.
    fingerprint      TEXT NOT NULL CHECK (length(fingerprint) = 32),
    occurred_at      TIMESTAMPTZ NOT NULL,
    received_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The source gave no time, or an impossible one: this is when it arrived.
    time_adjusted    BOOLEAN NOT NULL DEFAULT FALSE,
    agent_id         UUID REFERENCES agents(id) ON DELETE SET NULL,
    host             TEXT,
    source_ip        INET,
    source_port      INTEGER,
    destination_ip   INET,
    destination_port INTEGER,
    username         TEXT,
    category         TEXT NOT NULL CHECK (category IN ('authentication', 'privilege', 'network', 'web', 'malware',
        'file', 'process', 'configuration', 'system', 'other')),
    severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    outcome          TEXT CHECK (outcome IN ('success', 'failure', 'allowed', 'blocked')),
    title            TEXT NOT NULL,
    rule_id          TEXT,
    techniques       TEXT[] NOT NULL DEFAULT '{}',
    confidence       SMALLINT CHECK (confidence BETWEEN 0 AND 100),
    correlation_id   TEXT,
    -- As received, without secrets.
    raw              TEXT NOT NULL,
    PRIMARY KEY (source_id, fingerprint, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX security_events_time_idx ON security_events (tenant_id, occurred_at DESC, id DESC);
-- Finds events without a usable time that are sent again.
CREATE INDEX security_events_adjusted_idx ON security_events (source_id, fingerprint) WHERE time_adjusted;
CREATE INDEX security_events_host_idx ON security_events (agent_id, occurred_at DESC) WHERE agent_id IS NOT NULL;
CREATE INDEX security_events_source_ip_idx ON security_events (source_ip, occurred_at DESC) WHERE source_ip IS NOT NULL;
CREATE INDEX security_events_username_idx ON security_events (username, occurred_at DESC) WHERE username IS NOT NULL;

-- Creates the partitions from seven days ago until three days ahead. Safe to
-- run at any time and from several processes.
CREATE FUNCTION security_events_create_partitions() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    d DATE;
    today DATE := (now() AT TIME ZONE 'UTC')::date;
    part TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('security_events_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR i IN -7..3 LOOP
        d := today + i;
        part := 'security_events_' || to_char(d, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)',
                part, d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00');
            -- Without a policy: customers only reach it through the table above.
            EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
        END IF;
    END LOOP;
END $$;

-- Drops the partitions of days that ended more than `keep_days` days ago.
CREATE FUNCTION security_events_drop_partitions(keep_days INTEGER) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE
    part TEXT;
    dropped BIGINT := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('security_events_partitions'));
    PERFORM set_config('lock_timeout', '5s', true);
    FOR part IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'security_events'::regclass AND c.relname ~ '^security_events_[0-9]{8}$'
          AND to_date(right(c.relname, 8), 'YYYYMMDD') < (now() AT TIME ZONE 'UTC')::date - keep_days
    LOOP
        EXECUTE format('DROP TABLE %I', part);
        dropped := dropped + 1;
    END LOOP;
    RETURN dropped;
END $$;

SELECT security_events_create_partitions();

ALTER TABLE security_sources ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_sources USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON security_sources AS RESTRICTIVE USING (true) WITH CHECK (
    (integration_id IS NULL OR EXISTS (SELECT 1 FROM integrations p WHERE p.id = security_sources.integration_id))
    AND (created_by IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = security_sources.created_by)));
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_events USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON security_events AS RESTRICTIVE USING (true) WITH CHECK (
    EXISTS (SELECT 1 FROM security_sources p WHERE p.id = security_events.source_id)
    AND (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = security_events.agent_id)));

INSERT INTO permissions (code, description) VALUES
    ('security_events.read', 'Search security events'),
    ('security_sources.write', 'Manage what sends security events');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r, permissions p WHERE r.is_builtin
    AND ((r.name = 'administrator' AND p.code IN ('security_events.read', 'security_sources.write'))
        OR (r.name IN ('security_analyst', 'auditor') AND p.code = 'security_events.read'));

SELECT invoker_grant_tenant_role();
