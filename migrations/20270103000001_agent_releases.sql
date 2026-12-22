-- Signed agent releases and self-update jobs.
--
-- A release is an agent binary plus a manifest signed with an operator-held
-- Ed25519 release key. The server checks the signature on upload against
-- its configured release keys; agents check it again against the keys in
-- their own agent.toml before installing.

CREATE TABLE agent_releases (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    version      TEXT NOT NULL CHECK (version ~ '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'),
    target       TEXT NOT NULL CHECK (target ~ '^[A-Za-z0-9_]{1,16}-linux$'),
    sha256       TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes   BIGINT NOT NULL CHECK (size_bytes > 0),
    key_id       TEXT NOT NULL,
    -- The complete SignedRelease document as uploaded.
    signed       JSONB NOT NULL,
    binary_data  BYTEA NOT NULL,
    uploaded_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    uploaded_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A withdrawn release is no longer offered or downloadable.
    withdrawn_at TIMESTAMPTZ,
    UNIQUE (version, target)
);

ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check
    CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory', 'update_agent'));
CREATE INDEX agent_jobs_update_idx ON agent_jobs (agent_id) WHERE kind = 'update_agent' AND status IN ('queued', 'delivered');

INSERT INTO permissions (code, description) VALUES
    ('agents.update', 'Publish signed agent releases and roll out agent updates');
INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, 'agents.update' FROM roles r WHERE r.name = 'administrator';
