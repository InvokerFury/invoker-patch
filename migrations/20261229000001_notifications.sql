-- Notifications: alert events are written in the same transaction as the
-- change that causes them (transactional outbox). The worker routes each
-- new event through the alert rules into per-channel deliveries, then
-- delivers them with retries, exponential backoff and dead-lettering.
--
-- Events are emitted on transitions only (a new finding, a KEV listing,
-- a failed patch), never on unchanged inventory scans. An open event with
-- the same dedup key is counted again instead of notifying again.

CREATE TABLE notification_channels (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    kind            TEXT NOT NULL CHECK (kind IN ('telegram', 'email')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    -- Non-secret settings: Telegram chat id; SMTP host, port, TLS mode,
    -- username, sender and recipients.
    settings        JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Bot token or SMTP password, sealed with the master key and bound to
    -- this row ("v1.<key-id>.<base64>"). Never returned by the API.
    secret          TEXT,
    -- Masked form for display, e.g. "••••PsVM".
    secret_hint     TEXT,
    created_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_success_at TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ,
    last_error      TEXT CHECK (length(last_error) <= 1000)
);

CREATE TABLE alert_rules (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    -- Event kinds this rule handles; empty means every kind.
    event_kinds             TEXT[] NOT NULL DEFAULT '{}',
    min_severity            TEXT NOT NULL DEFAULT 'high'
                            CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    -- Host criticalities this rule handles; empty means any.
    criticalities           TEXT[] NOT NULL DEFAULT '{}'
                            CHECK (criticalities <@ ARRAY['low', 'medium', 'high', 'critical']),
    -- Specific hosts; empty means any.
    agent_ids               UUID[] NOT NULL DEFAULT '{}',
    kev_only                BOOLEAN NOT NULL DEFAULT FALSE,
    channel_ids             UUID[] NOT NULL CHECK (cardinality(channel_ids) BETWEEN 1 AND 20),
    notify_recovery         BOOLEAN NOT NULL DEFAULT TRUE,
    -- Unacknowledged after this long: also notify the escalation channels.
    escalate_after_minutes  INTEGER CHECK (escalate_after_minutes BETWEEN 5 AND 10080),
    escalation_channel_ids  UUID[] NOT NULL DEFAULT '{}',
    -- Suppression: matching events are recorded but not sent until then.
    muted_until             TIMESTAMPTZ,
    created_by              UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (escalate_after_minutes IS NULL OR cardinality(escalation_channel_ids) >= 1)
);

CREATE TABLE alert_events (
    id               BIGSERIAL PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
    severity         TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    -- Identifies "the same problem" (e.g. host + CVE); see the index below.
    dedup_key        TEXT NOT NULL CHECK (length(dedup_key) <= 300),
    title            TEXT NOT NULL CHECK (length(title) <= 300),
    summary          TEXT NOT NULL CHECK (length(summary) <= 4000),
    details          JSONB NOT NULL DEFAULT '{}'::jsonb,
    agent_id         UUID REFERENCES agents(id) ON DELETE SET NULL,
    cve_id           TEXT,
    patch_job_id     UUID REFERENCES patch_jobs(id) ON DELETE SET NULL,
    kev              BOOLEAN NOT NULL DEFAULT FALSE,
    -- Host criticality when the event happened (for routing).
    criticality      TEXT,
    state            TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
    -- Set on a recovery event: the event it resolves.
    recovery_of      BIGINT REFERENCES alert_events(id) ON DELETE CASCADE,
    occurrences      INTEGER NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- NULL until the worker has routed it through the rules.
    routed_at        TIMESTAMPTZ,
    acknowledged_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    acknowledged_at  TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ,
    escalated_at     TIMESTAMPTZ
);
-- At most one unresolved event per problem: repeats are counted, not sent.
CREATE UNIQUE INDEX alert_events_open_dedup_idx ON alert_events (dedup_key)
    WHERE state <> 'resolved' AND recovery_of IS NULL;
CREATE INDEX alert_events_unrouted_idx ON alert_events (id) WHERE routed_at IS NULL;
CREATE INDEX alert_events_created_idx ON alert_events (created_at DESC);
CREATE INDEX alert_events_agent_idx ON alert_events (agent_id);
CREATE INDEX alert_events_open_idx ON alert_events (state, created_at) WHERE state = 'open';

CREATE TABLE notification_deliveries (
    id              BIGSERIAL PRIMARY KEY,
    event_id        BIGINT NOT NULL REFERENCES alert_events(id) ON DELETE CASCADE,
    rule_id         UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
    channel_id      UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    purpose         TEXT NOT NULL DEFAULT 'notify' CHECK (purpose IN ('notify', 'escalation')),
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sending', 'sent', 'failed', 'dead', 'suppressed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A worker holds a 'sending' row until then; after it, the row is
    -- retried (the worker crashed mid-send).
    locked_until    TIMESTAMPTZ,
    last_error      TEXT CHECK (length(last_error) <= 1000),
    sent_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (event_id, channel_id, purpose)
);
CREATE INDEX notification_deliveries_due_idx ON notification_deliveries (next_attempt_at)
    WHERE status IN ('pending', 'failed', 'sending');
CREATE INDEX notification_deliveries_channel_idx ON notification_deliveries (channel_id, created_at DESC);
