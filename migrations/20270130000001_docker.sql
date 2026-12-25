-- Docker containers and images of each host, replaced by every inventory
-- report. Current state only: there is no history to retain.

ALTER TABLE agents
    -- NULL without Docker, or with an agent that does not report it.
    ADD COLUMN docker_reported_at TIMESTAMPTZ,
    ADD COLUMN docker_version     TEXT,
    -- Why the last query failed; the rows are then from the report before.
    ADD COLUMN docker_error       TEXT;

CREATE TABLE host_containers (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    container_id    TEXT NOT NULL,
    name            TEXT NOT NULL,
    image           TEXT NOT NULL,
    image_id        TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN
        ('created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead')),
    health          TEXT CHECK (health IN ('starting', 'healthy', 'unhealthy')),
    -- Docker Compose project.
    project         TEXT,
    -- Published ports, such as 0.0.0.0:8080->80/tcp.
    ports           TEXT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ,
    -- When this state and health were first reported.
    since           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, container_id)
);

CREATE TABLE host_images (
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    image_id        TEXT NOT NULL,
    tags            TEXT[] NOT NULL DEFAULT '{}',
    size_bytes      BIGINT NOT NULL,
    created_at      TIMESTAMPTZ,
    PRIMARY KEY (agent_id, image_id)
);
