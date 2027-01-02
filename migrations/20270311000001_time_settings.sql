-- How times are written for people, and the time servers that the clock of
-- the Invoker server is compared with. Times are stored as before.

CREATE TABLE time_settings (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    timezone        TEXT NOT NULL DEFAULT 'Asia/Jakarta' CHECK (char_length(timezone) BETWEEN 1 AND 64),
    date_format     TEXT NOT NULL DEFAULT 'iso' CHECK (date_format IN ('iso', 'dmy', 'text')),
    hour12          BOOLEAN NOT NULL DEFAULT FALSE,
    -- system: the servers that the operating system uses.
    ntp_source      TEXT NOT NULL DEFAULT 'system' CHECK (ntp_source IN ('system', 'custom', 'off')),
    ntp_servers     TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(ntp_servers) <= 4),
    poll_minutes    INTEGER NOT NULL DEFAULT 5 CHECK (poll_minutes BETWEEN 1 AND 1440),
    -- A change or a person asks the workers to compare now.
    check_asked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ntp_source <> 'custom' OR cardinality(ntp_servers) > 0)
);
INSERT INTO time_settings DEFAULT VALUES;

-- The last comparison on each machine with a worker.
CREATE TABLE clock_checks (
    machine     TEXT PRIMARY KEY CHECK (char_length(machine) BETWEEN 1 AND 255),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Milliseconds that the clock is ahead; NULL when no server answered.
    offset_ms   DOUBLE PRECISION,
    answers     JSONB NOT NULL
);

SELECT invoker_grant_tenant_role();
