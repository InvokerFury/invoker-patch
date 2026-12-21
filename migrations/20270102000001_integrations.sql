-- Sprint 9: optional read-only integrations (Zabbix, later Wazuh).
-- An integration adds external context to hosts; nothing in Invoker Patch
-- depends on it, and nothing is ever written to the external system.

CREATE TABLE integrations (
    id                    UUID PRIMARY KEY,
    kind                  TEXT NOT NULL CHECK (kind IN ('zabbix', 'wazuh')),
    name                  TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    enabled               BOOLEAN NOT NULL DEFAULT true,
    -- Non-secret settings (URL, CA, filters, poll interval).
    settings              JSONB NOT NULL,
    -- Credential sealed with the secrets master key (context `integration:<id>`).
    secret                TEXT,
    secret_hint           TEXT,
    status                TEXT NOT NULL DEFAULT 'never'
                          CHECK (status IN ('never', 'running', 'ok', 'failed')),
    last_attempt_at       TIMESTAMPTZ,
    last_success_at       TIMESTAMPTZ,
    last_duration_ms      BIGINT,
    last_error            TEXT CHECK (length(last_error) <= 1000),
    consecutive_failures  INTEGER NOT NULL DEFAULT 0,
    next_run_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Provider-specific incremental state (e.g. last alert timestamp).
    cursor                JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by            UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX integrations_name_key ON integrations (lower(name));
CREATE INDEX integrations_due_idx ON integrations (next_run_at) WHERE enabled;

-- Hosts known to the external system and their link to an agent.
-- link_method: hostname / ip (automatic), manual (operator), excluded
-- (operator said "not one of ours"; agent_id stays NULL and automatic
-- correlation leaves it alone).
CREATE TABLE integration_hosts (
    integration_id  UUID NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    external_id     TEXT NOT NULL CHECK (length(external_id) BETWEEN 1 AND 64),
    name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
    display_name    TEXT CHECK (length(display_name) <= 255),
    ips             TEXT[] NOT NULL DEFAULT '{}',
    availability    TEXT NOT NULL DEFAULT 'unknown'
                    CHECK (availability IN ('available', 'unavailable', 'unknown')),
    -- Provider status text, e.g. a Wazuh agent's "active"/"disconnected".
    external_status TEXT CHECK (length(external_status) <= 32),
    disabled        BOOLEAN NOT NULL DEFAULT false,
    agent_id        UUID REFERENCES agents(id) ON DELETE SET NULL,
    link_method     TEXT CHECK (link_method IN ('hostname', 'ip', 'manual', 'excluded')),
    linked_at       TIMESTAMPTZ,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (integration_id, external_id),
    CHECK ((agent_id IS NULL) = (link_method IS NULL OR link_method = 'excluded'))
);
CREATE UNIQUE INDEX integration_hosts_agent_key
    ON integration_hosts (integration_id, agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX integration_hosts_agent_idx ON integration_hosts (agent_id) WHERE agent_id IS NOT NULL;

-- Problems (Zabbix) and security alerts (Wazuh). Text is external data,
-- stored and displayed only.
CREATE TABLE integration_events (
    id               BIGSERIAL PRIMARY KEY,
    integration_id   UUID NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    external_id      TEXT NOT NULL CHECK (length(external_id) BETWEEN 1 AND 128),
    external_host_id TEXT NOT NULL CHECK (length(external_host_id) BETWEEN 1 AND 64),
    agent_id         UUID REFERENCES agents(id) ON DELETE SET NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title            TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 500),
    rule_id          TEXT CHECK (length(rule_id) <= 64),
    acknowledged     BOOLEAN NOT NULL DEFAULT false,
    data             JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at      TIMESTAMPTZ NOT NULL,
    first_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at      TIMESTAMPTZ,
    UNIQUE (integration_id, external_id)
);
CREATE INDEX integration_events_agent_idx ON integration_events (agent_id, occurred_at DESC)
    WHERE agent_id IS NOT NULL;
CREATE INDEX integration_events_open_idx ON integration_events (integration_id)
    WHERE resolved_at IS NULL;
CREATE INDEX integration_events_occurred_idx ON integration_events (occurred_at);
