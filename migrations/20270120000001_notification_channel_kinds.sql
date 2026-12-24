-- More kinds of notification channels. For Slack, Teams and Discord the
-- webhook URL is the credential: it is stored sealed in `secret`.
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
    CHECK (kind IN ('telegram', 'email', 'slack', 'teams', 'discord', 'ntfy', 'webhook'));
