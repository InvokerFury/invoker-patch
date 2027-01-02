-- A channel can get every alert without a rule made by hand: saving it makes
-- this rule, and deleting the channel takes the rule with it.
ALTER TABLE alert_rules ADD COLUMN automatic BOOLEAN NOT NULL DEFAULT FALSE;

-- Who has channels but no rule at all was never told of an alert. Channels
-- that only send reports, and those that would open a ticket for each alert,
-- are left alone.
INSERT INTO alert_rules (tenant_id, name, min_severity, channel_ids, automatic)
SELECT c.tenant_id, 'All alerts: ' || left(c.name, 79) || ' ' || left(c.id::text, 8), 'info', ARRAY[c.id], TRUE
FROM notification_channels c
WHERE c.enabled AND c.kind NOT IN ('jira', 'servicenow')
  AND NOT EXISTS (SELECT 1 FROM alert_rules r WHERE r.tenant_id = c.tenant_id)
  AND NOT EXISTS (SELECT 1 FROM report_schedules s WHERE s.channel_id = c.id);

-- What is still open there is sent once. Nobody was told of it. The same for
-- rules with "KEV only" that name other kinds than vulnerabilities: that option
-- used to hold back all of those.
UPDATE alert_events e SET routed_at = NULL, released_at = now()
WHERE e.state = 'open' AND e.recovery_of IS NULL AND NOT e.told_before AND e.routed_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM alert_rules r WHERE r.tenant_id = e.tenant_id
    AND (r.automatic OR (r.enabled AND r.kev_only AND e.kind = ANY(r.event_kinds) AND e.kind NOT LIKE 'vulnerability.%')))
  AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = e.id);
