-- Runbooks can turn a service on or off. Older agents do not know these steps
-- and would never answer. The steps need a decision already: the trigger
-- agent_jobs_need_decision lists those that only read.
ALTER TABLE agents ADD COLUMN switches_services BOOLEAN NOT NULL DEFAULT FALSE;
