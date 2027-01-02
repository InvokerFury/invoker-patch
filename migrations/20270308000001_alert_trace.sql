-- Follow an alert from its event to the answer of the service that took it.
ALTER TABLE notification_deliveries
    -- When a worker last took it for sending.
    ADD COLUMN claimed_at TIMESTAMPTZ,
    -- What the service said when it accepted the message, e.g. the answer of
    -- the mail server. Never contains a credential.
    ADD COLUMN response TEXT CHECK (length(response) <= 500);

ALTER TABLE notification_channels
    ADD COLUMN last_test_at TIMESTAMPTZ,
    -- NULL when the last test was accepted.
    ADD COLUMN last_test_error TEXT CHECK (length(last_test_error) <= 1000);
