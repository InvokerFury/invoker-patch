-- Sprint 6: patch jobs, approvals, maintenance windows and the signed
-- agent job queue.
--
-- Flow: a patch job is created for a set of hosts and a selection. Each
-- host gets a dry-run (agent_jobs kind 'dry_run'); its plan and digest are
-- stored on the target. Once every host has planned, the job waits for an
-- approval by a different user. After approval an operator starts it; the
-- worker dispatches 'apply' jobs carrying the approved digest in batches,
-- inside the maintenance window, and verifies each host afterwards.

CREATE TABLE maintenance_windows (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    description         TEXT CHECK (length(description) <= 1000),
    -- ISO weekdays, 1 = Monday ... 7 = Sunday.
    days_of_week        SMALLINT[] NOT NULL
                        CHECK (cardinality(days_of_week) BETWEEN 1 AND 7
                               AND days_of_week <@ ARRAY[1,2,3,4,5,6,7]::SMALLINT[]),
    start_time          TIME NOT NULL,
    duration_minutes    INTEGER NOT NULL CHECK (duration_minutes BETWEEN 15 AND 1440),
    -- Offset of the window's local time from UTC, e.g. 420 for UTC+7.
    utc_offset_minutes  INTEGER NOT NULL DEFAULT 0 CHECK (utc_offset_minutes BETWEEN -840 AND 840),
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_by          UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE patch_jobs (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description             TEXT CHECK (length(description) <= 2000),
    -- {"kind": "all" | "security" | "packages" | "advisories" | "cves", ...}
    selection               JSONB NOT NULL,
    allow_removals          BOOLEAN NOT NULL DEFAULT FALSE,
    reboot                  TEXT NOT NULL DEFAULT 'never' CHECK (reboot IN ('never', 'if_required')),
    status                  TEXT NOT NULL DEFAULT 'planning' CHECK (status IN (
                                'planning', 'awaiting_approval', 'approved', 'rejected',
                                'running', 'completed', 'completed_with_failures', 'failed',
                                'cancelled')),
    maintenance_window_id   UUID REFERENCES maintenance_windows(id) ON DELETE RESTRICT,
    -- Rollout: canary hosts first, then batches; stop after max_failures.
    canary_count            INTEGER NOT NULL DEFAULT 1 CHECK (canary_count BETWEEN 0 AND 100),
    batch_size              INTEGER NOT NULL DEFAULT 10 CHECK (batch_size BETWEEN 1 AND 1000),
    max_parallel            INTEGER NOT NULL DEFAULT 5 CHECK (max_parallel BETWEEN 1 AND 200),
    max_failures            INTEGER NOT NULL DEFAULT 0 CHECK (max_failures BETWEEN 0 AND 1000),
    -- Upper bound for one host's apply, from dispatch to result.
    apply_timeout_minutes   INTEGER NOT NULL DEFAULT 120 CHECK (apply_timeout_minutes BETWEEN 10 AND 720),
    idempotency_key         TEXT CHECK (length(idempotency_key) BETWEEN 1 AND 100),
    created_by              UUID NOT NULL REFERENCES users(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    approved_by             UUID REFERENCES users(id),
    approved_at             TIMESTAMPTZ,
    reboot_authorized_by    UUID REFERENCES users(id),
    reboot_authorized_at    TIMESTAMPTZ,
    started_by              UUID REFERENCES users(id),
    started_at              TIMESTAMPTZ,
    finished_at             TIMESTAMPTZ,
    cancelled_by            UUID REFERENCES users(id),
    cancelled_at            TIMESTAMPTZ,
    -- Why a job stopped early (failure threshold, cancellation, ...).
    status_detail           TEXT,
    CHECK (reboot = 'never' OR reboot_authorized_by IS NOT NULL OR approved_by IS NULL)
);
CREATE UNIQUE INDEX patch_jobs_idempotency_idx ON patch_jobs (created_by, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX patch_jobs_status_idx ON patch_jobs (status, created_at DESC);

CREATE TABLE patch_job_targets (
    id                  BIGSERIAL PRIMARY KEY,
    job_id              UUID NOT NULL REFERENCES patch_jobs(id) ON DELETE CASCADE,
    agent_id            UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    status              TEXT NOT NULL DEFAULT 'planning' CHECK (status IN (
                            'planning', 'planned', 'nothing_to_do', 'plan_failed',
                            'queued', 'running', 'verifying', 'verified', 'failed',
                            'plan_changed', 'rejected', 'timed_out',
                            'verification_failed', 'cancelled', 'skipped')),
    -- 0 = canary; 1.. = batches, assigned when the job starts.
    batch               INTEGER,
    -- Selection as sent to this host (CVEs resolved to packages).
    selection           JSONB,
    plan                JSONB,
    plan_digest         TEXT CHECK (plan_digest ~ '^[0-9a-f]{64}$'),
    plan_changes        INTEGER,
    plan_removals       INTEGER,
    planned_at          TIMESTAMPTZ,
    dispatched_at       TIMESTAMPTZ,
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    exit_code           INTEGER,
    reboot_required     BOOLEAN,
    error               TEXT,
    output              TEXT,
    verified_at         TIMESTAMPTZ,
    verification        JSONB,
    UNIQUE (job_id, agent_id)
);
CREATE INDEX patch_job_targets_agent_idx ON patch_job_targets (agent_id, job_id);
CREATE INDEX patch_job_targets_open_idx ON patch_job_targets (job_id, status);

-- What actually changed on a host, from its package database.
CREATE TABLE patch_transactions (
    id              BIGSERIAL PRIMARY KEY,
    target_id       BIGINT NOT NULL REFERENCES patch_job_targets(id) ON DELETE CASCADE,
    action          TEXT NOT NULL CHECK (action IN ('install', 'upgrade', 'downgrade', 'reinstall', 'remove')),
    package         TEXT NOT NULL,
    arch            TEXT NOT NULL,
    from_version    TEXT,
    to_version      TEXT
);
CREATE INDEX patch_transactions_target_idx ON patch_transactions (target_id);

CREATE TABLE patch_approvals (
    id              BIGSERIAL PRIMARY KEY,
    job_id          UUID NOT NULL REFERENCES patch_jobs(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id),
    decision        TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
    comment         TEXT CHECK (length(comment) <= 2000),
    -- The plan digests this decision covered, per agent.
    plan_digests    JSONB NOT NULL,
    reboot_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    decided_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX patch_approvals_job_idx ON patch_approvals (job_id);

-- Signed-job queue per agent. The job is signed when delivered, so its
-- validity window starts then and ends at the deadline.
CREATE TABLE agent_jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    target_id       BIGINT REFERENCES patch_job_targets(id) ON DELETE SET NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory')),
    operation       JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'delivered', 'completed', 'expired', 'cancelled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deadline        TIMESTAMPTZ NOT NULL,
    delivered_at    TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    outcome         TEXT,
    result          JSONB
);
CREATE INDEX agent_jobs_queue_idx ON agent_jobs (agent_id, created_at) WHERE status = 'queued';
CREATE INDEX agent_jobs_target_idx ON agent_jobs (target_id);
