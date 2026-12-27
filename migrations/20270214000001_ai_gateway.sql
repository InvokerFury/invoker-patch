-- Connections to AI providers, their use and limits, and the questions that
-- people ask. Off until a customer turns it on. See
-- docs/architecture/adr/0012-ai-gateway.md.

-- One row for each customer that ever changed something. Without a row AI is off.
CREATE TABLE ai_settings (
    tenant_id           UUID PRIMARY KEY DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    -- For each calendar month in UTC.
    monthly_tokens      BIGINT NOT NULL DEFAULT 2000000 CHECK (monthly_tokens BETWEEN 0 AND 1000000000000),
    -- Millionths of a US dollar. NULL: no limit in money.
    monthly_cost        BIGINT CHECK (monthly_cost BETWEEN 0 AND 1000000000000),
    requests_per_minute INTEGER NOT NULL DEFAULT 30 CHECK (requests_per_minute BETWEEN 1 AND 1000),
    updater_name        TEXT,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ai_providers (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    name                TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    -- Kind, model, address and limits, without the key.
    settings            JSONB NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
    -- Sealed with the master key.
    secret              TEXT,
    secret_hint         TEXT,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    -- The lowest is asked first, the next one when it fails.
    position            INTEGER NOT NULL DEFAULT 1 CHECK (position BETWEEN 1 AND 100),
    -- Millionths of a US dollar for a million tokens. NULL: not known.
    input_price         BIGINT CHECK (input_price BETWEEN 0 AND 100000000000),
    output_price        BIGINT CHECK (output_price BETWEEN 0 AND 100000000000),
    failures            INTEGER NOT NULL DEFAULT 0,
    -- Not asked before this time, after several failures in a row.
    paused_until        TIMESTAMPTZ,
    last_error          TEXT,
    last_error_at       TIMESTAMPTZ,
    last_success_at     TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ai_providers_name_key UNIQUE (tenant_id, name),
    CHECK ((input_price IS NULL) = (output_price IS NULL))
);

CREATE TABLE ai_runs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requester_name      TEXT NOT NULL,
    -- What the person, or the API token they used, was allowed at that time.
    -- The run has these and the person's present permissions, never more.
    permissions         TEXT[] NOT NULL,
    question            TEXT NOT NULL CHECK (char_length(question) BETWEEN 1 AND 4000),
    status              TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'running', 'answered', 'failed')),
    answer              TEXT,
    -- Records that the answer names: [{"ref", "kind", "label", "path"}].
    evidence            JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(evidence) = 'array'),
    -- What was looked up: [{"tool", "input", "outcome", "records"}].
    steps               JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(steps) = 'array'),
    -- Hosts whose data was looked up. Who may not see all of them any more
    -- does not see the answer either.
    host_ids            UUID[] NOT NULL DEFAULT '{}',
    error               TEXT,
    provider_name       TEXT,
    model               TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ
);
CREATE INDEX ai_runs_user_idx ON ai_runs (user_id, created_at DESC);
CREATE INDEX ai_runs_open_idx ON ai_runs (created_at) WHERE status IN ('waiting', 'running');

-- Every request to a provider. It is written before the request with the most
-- it can use, so that requests at the same time cannot pass the limit together.
CREATE TABLE ai_calls (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id           UUID NOT NULL DEFAULT COALESCE(invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')
        REFERENCES tenants(id),
    run_id              UUID REFERENCES ai_runs(id) ON DELETE SET NULL,
    provider_id         UUID REFERENCES ai_providers(id) ON DELETE SET NULL,
    provider_name       TEXT NOT NULL,
    model               TEXT NOT NULL,
    purpose             TEXT NOT NULL CHECK (purpose IN ('question', 'test')),
    -- `sent` until the answer is there; otherwise `ok` or the kind of error.
    outcome             TEXT NOT NULL DEFAULT 'sent',
    input_tokens        BIGINT NOT NULL CHECK (input_tokens >= 0),
    output_tokens       BIGINT NOT NULL CHECK (output_tokens >= 0),
    -- The figures are the highest possible, not what the provider reported.
    estimated           BOOLEAN NOT NULL DEFAULT TRUE,
    -- Millionths of a US dollar. NULL: the price is not known.
    cost                BIGINT CHECK (cost >= 0),
    duration_ms         BIGINT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ai_calls_tenant_idx ON ai_calls (tenant_id, created_at DESC);
CREATE INDEX ai_calls_run_idx ON ai_calls (run_id) WHERE run_id IS NOT NULL;
CREATE INDEX ai_calls_provider_idx ON ai_calls (provider_id) WHERE provider_id IS NOT NULL;

ALTER TABLE ai_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON ai_settings USING (tenant_id = invoker_tenant_id());
ALTER TABLE ai_providers ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON ai_providers USING (tenant_id = invoker_tenant_id());
ALTER TABLE ai_runs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON ai_runs USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON ai_runs AS RESTRICTIVE USING (true) WITH CHECK (
    EXISTS (SELECT 1 FROM users p WHERE p.id = ai_runs.user_id));
ALTER TABLE ai_calls ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON ai_calls USING (tenant_id = invoker_tenant_id());
CREATE POLICY named_rows ON ai_calls AS RESTRICTIVE USING (true) WITH CHECK (
    (run_id IS NULL OR EXISTS (SELECT 1 FROM ai_runs p WHERE p.id = ai_calls.run_id))
    AND (provider_id IS NULL OR EXISTS (SELECT 1 FROM ai_providers p WHERE p.id = ai_calls.provider_id)));

INSERT INTO permissions (code, description) VALUES
    ('ai.use', 'Ask the AI about what the user may see'),
    ('ai.write', 'Turn AI on, and manage its providers and limits');
INSERT INTO role_permissions (role_id, permission_code)
SELECT id, 'ai.use' FROM roles WHERE is_builtin AND name IN ('administrator', 'security_analyst', 'patch_operator')
UNION ALL SELECT id, 'ai.write' FROM roles WHERE is_builtin AND name = 'administrator';

SELECT invoker_grant_tenant_role();
