-- Patch schedules: the worker creates and plans a patch job for a host
-- group on a daily, weekly or monthly rhythm. The job is an ordinary one:
-- a second person approves its plans before anything is installed.

CREATE TABLE patch_schedules (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    group_id                UUID NOT NULL REFERENCES host_groups(id),
    selection               TEXT NOT NULL CHECK (selection IN ('all', 'security', 'kernel')),
    allow_removals          BOOLEAN NOT NULL DEFAULT FALSE,
    reboot                  TEXT NOT NULL DEFAULT 'never' CHECK (reboot IN ('never', 'if_required')),
    maintenance_window_id   UUID REFERENCES maintenance_windows(id),
    -- Same limits as patch_jobs.
    canary_count            INTEGER NOT NULL CHECK (canary_count BETWEEN 0 AND 100),
    batch_size              INTEGER NOT NULL CHECK (batch_size BETWEEN 1 AND 1000),
    max_parallel            INTEGER NOT NULL CHECK (max_parallel BETWEEN 1 AND 200),
    max_failures            INTEGER NOT NULL CHECK (max_failures BETWEEN 0 AND 1000),
    apply_timeout_minutes   INTEGER NOT NULL CHECK (apply_timeout_minutes BETWEEN 10 AND 720),
    -- The approval also starts the job, in its maintenance window.
    auto_start              BOOLEAN NOT NULL DEFAULT FALSE,
    frequency               TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly', 'monthly')),
    weekday                 INTEGER CHECK (weekday BETWEEN 1 AND 7),
    month_day               INTEGER CHECK (month_day BETWEEN 1 AND 31),
    hour                    INTEGER NOT NULL CHECK (hour BETWEEN 0 AND 23),
    minute                  INTEGER NOT NULL CHECK (minute BETWEEN 0 AND 59),
    timezone                TEXT NOT NULL,
    next_run_at             TIMESTAMPTZ NOT NULL,
    last_run_at             TIMESTAMPTZ,
    last_status             TEXT CHECK (last_status IN ('planned', 'skipped', 'failed')),
    last_error              TEXT CHECK (length(last_error) <= 1000),
    -- Who last saved it. Jobs are created in this user's name, so this
    -- user cannot approve them.
    owner_id                UUID NOT NULL REFERENCES users(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (frequency <> 'weekly' OR weekday IS NOT NULL),
    CHECK (frequency <> 'monthly' OR month_day IS NOT NULL),
    -- Without a window an approval in working hours would patch at once.
    CHECK (NOT auto_start OR maintenance_window_id IS NOT NULL)
);
CREATE INDEX patch_schedules_due ON patch_schedules (next_run_at) WHERE enabled;

ALTER TABLE patch_jobs
    ADD COLUMN schedule_id UUID REFERENCES patch_schedules(id) ON DELETE SET NULL,
    ADD COLUMN auto_start BOOLEAN NOT NULL DEFAULT FALSE,
    -- When approvers were told; cleared when the job is planned again.
    ADD COLUMN approval_notified_at TIMESTAMPTZ;
CREATE INDEX patch_jobs_schedule_idx ON patch_jobs (schedule_id, created_at DESC)
    WHERE schedule_id IS NOT NULL;
-- No alerts for jobs that were already waiting before the upgrade.
UPDATE patch_jobs SET approval_notified_at = now();
