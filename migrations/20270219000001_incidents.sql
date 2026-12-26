-- Security incidents: related events as one case that a person works on. See
-- docs/architecture/adr/0016-incidents.md.

-- Events of this severity or a higher one open an incident.
ALTER TABLE security_sources ADD COLUMN incident_severity TEXT NOT NULL DEFAULT 'high'
    CHECK (incident_severity IN ('low', 'medium', 'high', 'critical', 'off'));

CREATE TABLE security_incidents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    -- Counted for each customer.
    number          INTEGER NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status          TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'contained', 'closed')),
    verdict         TEXT CHECK (verdict IN ('true_positive', 'false_positive', 'benign')),
    -- 0 to 100, with what it is made of.
    priority        SMALLINT NOT NULL CHECK (priority BETWEEN 0 AND 100),
    reasons         JSONB NOT NULL DEFAULT '[]',
    -- The host that it is about, as an event named it and as it is enrolled.
    host            TEXT,
    agent_id        UUID REFERENCES agents(id) ON DELETE SET NULL,
    assignee_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    -- What an event has to share to join, such as a rule on a host.
    keys            TEXT[] NOT NULL,
    -- All that joined; the rows of security_incident_events are limited.
    events          BIGINT NOT NULL,
    first_event_at  TIMESTAMPTZ NOT NULL,
    last_event_at   TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at       TIMESTAMPTZ,
    CONSTRAINT security_incidents_number_key UNIQUE (tenant_id, number),
    CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
    CHECK (status <> 'closed' OR verdict IS NOT NULL)
);
CREATE INDEX security_incidents_keys_idx ON security_incidents USING gin (keys);
CREATE INDEX security_incidents_list_idx ON security_incidents (tenant_id, created_at DESC);
CREATE INDEX security_incidents_agent_idx ON security_incidents (agent_id) WHERE agent_id IS NOT NULL;

-- Evidence. A copy of the main fields, because events are deleted earlier.
CREATE TABLE security_incident_events (
    incident_id     UUID NOT NULL REFERENCES security_incidents(id) ON DELETE CASCADE,
    event_id        UUID NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL,
    -- Why it belongs here: `first`, `rule`, `address`, `correlation` or `person`.
    reason          TEXT NOT NULL CHECK (reason IN ('first', 'rule', 'address', 'correlation', 'person')),
    source_name     TEXT NOT NULL,
    severity        TEXT NOT NULL,
    title           TEXT NOT NULL,
    host            TEXT,
    source_ip       INET,
    username        TEXT,
    outcome         TEXT,
    rule_id         TEXT,
    techniques      TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX security_incident_events_event_idx ON security_incident_events (event_id);

-- Every step, by whom and when. Never changed.
CREATE TABLE security_incident_steps (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id     UUID NOT NULL REFERENCES security_incidents(id),
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- NULL: the platform.
    actor_name      TEXT,
    kind            TEXT NOT NULL CHECK (kind IN ('opened', 'severity', 'status', 'assigned', 'comment', 'closed',
        'reopened')),
    text            TEXT NOT NULL CHECK (octet_length(text) <= 16000)
);
CREATE INDEX security_incident_steps_incident_idx ON security_incident_steps (incident_id, id);
CREATE FUNCTION security_incident_steps_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'steps of an incident are immutable';
END $$;
CREATE TRIGGER security_incident_steps_no_change BEFORE UPDATE OR DELETE ON security_incident_steps
    FOR EACH ROW EXECUTE FUNCTION security_incident_steps_immutable();

-- A rule that opens no incidents for a while. Its events are stored all the same.
CREATE TABLE security_mutes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    source_id       UUID NOT NULL REFERENCES security_sources(id),
    -- The id of the rule, or the title of events without one.
    rule            TEXT NOT NULL CHECK (char_length(rule) BETWEEN 1 AND 1000),
    title           TEXT NOT NULL,
    -- NULL: on every host. An enrolled host counts however its name is written.
    host            TEXT,
    agent_id        UUID REFERENCES agents(id) ON DELETE SET NULL,
    reason          TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    until           TIMESTAMPTZ NOT NULL,
    -- Events that opened nothing because of it.
    hits            BIGINT NOT NULL DEFAULT 0,
    creator_name    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX security_mutes_rule_idx ON security_mutes (source_id, rule);

-- Events that wait to be put into incidents.
CREATE TABLE security_incident_queue (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    event_id        UUID NOT NULL
);

ALTER TABLE security_incidents ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_incidents USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON security_incidents AS RESTRICTIVE USING (true) WITH CHECK (
    (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = security_incidents.agent_id))
    AND (assignee_id IS NULL OR EXISTS (SELECT 1 FROM users p WHERE p.id = security_incidents.assignee_id)));
ALTER TABLE security_incident_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_incident_events USING (incident_id IN (SELECT p.id FROM security_incidents p))
    WITH CHECK (EXISTS (SELECT 1 FROM security_incidents p WHERE p.id = security_incident_events.incident_id));
ALTER TABLE security_incident_steps ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_incident_steps USING (incident_id IN (SELECT p.id FROM security_incidents p))
    WITH CHECK (EXISTS (SELECT 1 FROM security_incidents p WHERE p.id = security_incident_steps.incident_id));
ALTER TABLE security_mutes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_mutes USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON security_mutes AS RESTRICTIVE USING (true) WITH CHECK (
    (agent_id IS NULL OR EXISTS (SELECT 1 FROM agents p WHERE p.id = security_mutes.agent_id))
    AND EXISTS (SELECT 1 FROM security_sources p WHERE p.id = security_mutes.source_id));
ALTER TABLE security_incident_queue ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_incident_queue USING (tenant_id = invoker_tenant_id());

INSERT INTO permissions (code, description) VALUES
    ('incidents.write', 'Work on security incidents: assign, comment, close, mute rules');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, 'incidents.write' FROM roles r WHERE r.is_builtin AND r.name IN ('administrator', 'security_analyst');

SELECT invoker_grant_tenant_role();
