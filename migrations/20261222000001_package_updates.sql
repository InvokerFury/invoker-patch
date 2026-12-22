-- Sprint 3: available updates reported by agents.

-- Vendor advisories seen in agent update metadata (RHSA/ALSA/RLSA/ELSA...).
-- Sprint 4 enriches these from vendor feeds; agents only supply id, kind
-- and severity. Retained indefinitely (small: one row per advisory).
CREATE TABLE vendor_advisories (
    id            TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    kind          TEXT NOT NULL CHECK (kind IN ('security', 'bugfix', 'enhancement', 'unknown')),
    severity      TEXT CHECK (severity IN ('critical', 'important', 'moderate', 'low')),
    source        TEXT NOT NULL DEFAULT 'agent',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Current available updates per host; replaced on each changed report.
CREATE TABLE package_updates (
    agent_id          UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    arch              TEXT NOT NULL,
    version           TEXT NOT NULL,
    installed_version TEXT,
    repository        TEXT,
    is_security       BOOLEAN NOT NULL DEFAULT false,
    advisory_ids      TEXT[] NOT NULL DEFAULT '{}',
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, name, arch)
);
CREATE INDEX package_updates_security_idx ON package_updates (agent_id) WHERE is_security;
CREATE INDEX package_updates_name_idx ON package_updates (name);
CREATE INDEX package_updates_advisories_idx ON package_updates USING gin (advisory_ids);

ALTER TABLE agents
    ADD COLUMN update_count          INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN security_update_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN updates_state         TEXT CHECK (updates_state IN ('ok', 'unavailable', 'error')),
    ADD COLUMN updates_refreshed_at  TIMESTAMPTZ,
    ADD COLUMN updates_error         TEXT;
CREATE INDEX agents_security_updates_idx ON agents (security_update_count) WHERE security_update_count > 0;
