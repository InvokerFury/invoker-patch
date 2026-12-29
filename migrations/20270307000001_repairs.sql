-- Runbooks can turn a service on or off, make room on a disk and set the clock
-- right. Older agents do not know these steps and would never answer. The
-- steps need a decision already: the trigger agent_jobs_need_decision lists
-- those that only read.
ALTER TABLE agents ADD COLUMN repairs_host BOOLEAN NOT NULL DEFAULT FALSE;
