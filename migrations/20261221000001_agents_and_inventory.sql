-- Sprint 2: agents, certificates, enrollment tokens, host facts and package inventory.

CREATE TABLE enrollment_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_hash  CHAR(64) NOT NULL,
    max_uses    INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 10000),
    uses        INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
    expires_at  TIMESTAMPTZ NOT NULL,
    created_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ,
    CHECK (uses <= max_uses)
);
CREATE UNIQUE INDEX enrollment_tokens_hash_uq ON enrollment_tokens (token_hash);

-- Normalised operating system releases seen in the fleet.
CREATE TABLE operating_systems (
    id          SERIAL PRIMARY KEY,
    distro_id   TEXT NOT NULL,           -- os-release ID: rhel, rocky, almalinux, ol, centos, debian, ubuntu
    version_id  TEXT NOT NULL,           -- os-release VERSION_ID
    name        TEXT NOT NULL,
    family      TEXT NOT NULL CHECK (family IN ('rpm', 'deb')),
    codename    TEXT,
    UNIQUE (distro_id, version_id)
);

CREATE TABLE agents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id          CHAR(32) NOT NULL,
    hostname            TEXT NOT NULL,
    fqdn                TEXT,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    agent_version       TEXT NOT NULL,
    operating_system_id INTEGER REFERENCES operating_systems(id),
    kernel_version      TEXT,
    architecture        TEXT,
    package_manager     TEXT CHECK (package_manager IN ('dnf', 'yum', 'apt')),
    reboot_required     BOOLEAN NOT NULL DEFAULT FALSE,
    facts               JSONB NOT NULL DEFAULT '{}'::jsonb,
    health              JSONB NOT NULL DEFAULT '{}'::jsonb,
    inventory_hash      CHAR(64),
    package_count       INTEGER NOT NULL DEFAULT 0,
    enrolled_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    enrolled_with       UUID REFERENCES enrollment_tokens(id) ON DELETE SET NULL,
    last_seen_at        TIMESTAMPTZ,
    last_inventory_at   TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX agents_machine_id_uq ON agents (machine_id);
CREATE INDEX agents_hostname_idx ON agents (lower(hostname));
CREATE INDEX agents_last_seen_idx ON agents (last_seen_at);
CREATE INDEX agents_os_idx ON agents (operating_system_id);

-- Client certificates issued to agents. Checked on every agent request.
CREATE TABLE agent_certificates (
    serial              TEXT PRIMARY KEY CHECK (serial ~ '^[0-9a-f]{2,64}$'),
    agent_id            UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    fingerprint_sha256  CHAR(64) NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at          TIMESTAMPTZ,
    revocation_reason   TEXT
);
CREATE INDEX agent_certificates_agent_idx ON agent_certificates (agent_id, not_after DESC);

CREATE TABLE repositories (
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    repo_id     TEXT NOT NULL,
    name        TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL,
    url         TEXT,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, repo_id)
);

-- Current package inventory. Large table: ~1-3k rows per host.
CREATE TABLE package_inventory (
    agent_id      UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    arch          TEXT NOT NULL,
    epoch         INTEGER NOT NULL DEFAULT 0,
    version       TEXT NOT NULL,
    release       TEXT NOT NULL DEFAULT '',
    repository    TEXT,
    source_name   TEXT,
    installed_at  TIMESTAMPTZ,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, name, arch, epoch, version, release)
);
-- Fleet-wide lookups by package name (e.g. "which hosts have openssl").
CREATE INDEX package_inventory_name_idx ON package_inventory (name, agent_id);

-- Append-only change log. Retention: see docs/operations/retention.md.
CREATE TABLE package_inventory_history (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent_id    UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    change      TEXT NOT NULL CHECK (change IN ('added', 'removed', 'upgraded', 'downgraded', 'reinstalled')),
    name        TEXT NOT NULL,
    arch        TEXT NOT NULL,
    from_evr    TEXT,
    to_evr      TEXT
);
CREATE INDEX package_inventory_history_agent_idx ON package_inventory_history (agent_id, observed_at DESC);
CREATE INDEX package_inventory_history_brin ON package_inventory_history USING brin (observed_at);
