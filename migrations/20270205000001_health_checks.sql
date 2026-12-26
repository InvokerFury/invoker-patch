-- Checks on the services and ports of a host group. A patch job runs them on
-- each host before and after patching, and a check that passed before and
-- fails afterwards counts as a failed host, so the rollout stops.

ALTER TABLE host_groups ADD COLUMN health_checks JSONB NOT NULL DEFAULT '[]';

-- Older agents do not know the checks and would refuse the signed job.
ALTER TABLE agents ADD COLUMN checks_health BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check
    CHECK (kind IN ('dry_run', 'apply', 'reboot', 'refresh_metadata', 'collect_inventory', 'update_agent',
                    'benchmark_scan', 'restart_services', 'check_health'));

-- `checking`: the packages are verified; the host still has to come back from
-- its reboot and pass its checks. `health_failed`: it did not.
ALTER TABLE patch_job_targets DROP CONSTRAINT patch_job_targets_status_check;
ALTER TABLE patch_job_targets ADD CONSTRAINT patch_job_targets_status_check CHECK (status IN (
    'planning', 'planned', 'nothing_to_do', 'plan_failed', 'queued', 'running', 'verifying', 'checking',
    'verified', 'failed', 'plan_changed', 'rejected', 'timed_out', 'verification_failed', 'health_failed',
    'cancelled', 'skipped'));
ALTER TABLE patch_job_targets
    -- The checks of the host's groups when it was dispatched.
    ADD COLUMN health_checks JSONB NOT NULL DEFAULT '[]',
    -- {"before": [...], "after": [...]}, as the agent reported them.
    ADD COLUMN health JSONB,
    ADD COLUMN checking_since TIMESTAMPTZ,
    ADD COLUMN health_job_id UUID REFERENCES agent_jobs(id) ON DELETE SET NULL;
CREATE INDEX patch_job_targets_checking_idx ON patch_job_targets (checking_since) WHERE status = 'checking';
