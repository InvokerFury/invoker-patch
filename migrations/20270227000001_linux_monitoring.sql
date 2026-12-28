-- More figures of Linux hosts: processes, open files, the kernel's work, the
-- clock, and what changed since the last sample. See
-- docs/operations/host-metrics.md.

-- NULL: the agent does not report them.
ALTER TABLE host_metrics
    ADD COLUMN tasks            INTEGER,
    ADD COLUMN open_files       BIGINT,
    -- Per second.
    ADD COLUMN context_switches REAL,
    ADD COLUMN interrupts       REAL;

ALTER TABLE host_metrics_hourly
    -- Those of `samples` that have the figures below.
    ADD COLUMN system_samples       INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN tasks_sum            DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN open_files_sum       DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN context_switches_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN interrupts_sum       DOUBLE PRECISION NOT NULL DEFAULT 0;

-- Seconds that the clock of the host is ahead of the server's; negative:
-- behind.
ALTER TABLE host_metrics_latest ADD COLUMN clock_offset INTEGER;

-- What the worker remembers of a host to notice changes, and since when a
-- figure is over its limit.
CREATE TABLE host_watch (
    agent_id   UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    -- Of the last sample that was looked at.
    sampled_at TIMESTAMPTZ NOT NULL,
    state      JSONB NOT NULL
) WITH (fillfactor = 70);
ALTER TABLE host_watch ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON host_watch USING (agent_id IN (SELECT p.id FROM agents p))
    WITH CHECK (EXISTS (SELECT 1 FROM agents p WHERE p.id = host_watch.agent_id));

SELECT invoker_grant_tenant_role();
