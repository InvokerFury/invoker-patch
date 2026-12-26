-- Checks that the server makes itself: websites, ports, certificates and the
-- registration of domains. See docs/operations/external-checks.md.

CREATE TABLE external_checks (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    -- `kind` and its fields, checked by the API.
    target        JSONB NOT NULL CHECK (jsonb_typeof(target) = 'object'),
    severity      TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    interval_secs INTEGER NOT NULL CHECK (interval_secs BETWEEN 60 AND 86400),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    updater_name  TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- What was found last. NULL: not checked yet.
    state         TEXT CHECK (state IN ('ok', 'failing', 'unknown')),
    -- Failures in a row, counted up to two.
    failures      SMALLINT NOT NULL DEFAULT 0,
    detail        TEXT,
    -- End of the certificate or registration.
    expires_at    TIMESTAMPTZ,
    response_ms   INTEGER,
    since         TIMESTAMPTZ,
    checked_at    TIMESTAMPTZ,

    next_run_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A worker is at it. Taken over when it does not finish.
    claimed_at    TIMESTAMPTZ,
    CONSTRAINT external_checks_name_key UNIQUE (tenant_id, name)
);
CREATE INDEX external_checks_due_idx ON external_checks (next_run_at) WHERE enabled;

-- How a website or port did, by hour. Seconds, because a failing check is
-- made more often than one that works.
CREATE TABLE external_check_hours (
    check_id    UUID NOT NULL REFERENCES external_checks(id) ON DELETE CASCADE,
    hour        TIMESTAMPTZ NOT NULL,
    up_secs     INTEGER NOT NULL,
    down_secs   INTEGER NOT NULL,
    -- Of the answers.
    answers     INTEGER NOT NULL,
    ms_sum      BIGINT NOT NULL,
    ms_max      INTEGER NOT NULL,
    PRIMARY KEY (check_id, hour)
);
CREATE INDEX external_check_hours_hour_idx ON external_check_hours (hour);

ALTER TABLE external_checks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON external_checks USING (tenant_id = invoker_tenant_id());
ALTER TABLE external_check_hours ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON external_check_hours USING (check_id IN (SELECT p.id FROM external_checks p))
    WITH CHECK (EXISTS (SELECT 1 FROM external_checks p WHERE p.id = external_check_hours.check_id));

SELECT invoker_grant_tenant_role();
