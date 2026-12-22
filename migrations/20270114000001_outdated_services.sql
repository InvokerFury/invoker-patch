-- Program files a running service still uses although an update replaced them;
-- it runs the old code until it is restarted. NULL when the agent could not or
-- did not check (older agents, failed services).
ALTER TABLE host_services ADD COLUMN outdated_files TEXT[];
