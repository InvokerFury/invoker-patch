-- Send the audit log to a syslog server or SIEM.

-- One current destination at most. An earlier one stays until it has got what
-- was meant for it, which includes the record that replaced it.
CREATE TABLE audit_forwarding (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    current         BOOLEAN NOT NULL DEFAULT TRUE,
    enabled         BOOLEAN NOT NULL,
    host            TEXT NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
    port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    transport       TEXT NOT NULL CHECK (transport IN ('tls', 'tcp', 'udp')),
    format          TEXT NOT NULL CHECK (format IN ('json', 'cef')),
    -- How messages are separated on TLS and TCP.
    framing         TEXT NOT NULL CHECK (framing IN ('newline', 'octet')),
    -- Trusted in addition to the system's certificates.
    ca_pem          TEXT CHECK (char_length(ca_pem) <= 65536),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_tried_at   TIMESTAMPTZ,
    last_sent_at    TIMESTAMPTZ,
    failing_since   TIMESTAMPTZ,
    last_error      TEXT,
    -- The alert for the current outage was sent.
    alerted         BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX audit_forwarding_current ON audit_forwarding (current) WHERE current;

-- Records that wait to be sent. A trigger fills it in the transaction of the
-- record itself: ids are handed out before the commit, so "everything after
-- the last id" would miss records of a slower transaction.
CREATE TABLE audit_outbox (
    destination_id  BIGINT NOT NULL REFERENCES audit_forwarding (id) ON DELETE CASCADE,
    audit_id        BIGINT NOT NULL,
    PRIMARY KEY (destination_id, audit_id)
);

CREATE FUNCTION audit_logs_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- A change of the destination takes this lock alone, so that no record
    -- falls between the old destination and the new one.
    PERFORM pg_advisory_xact_lock_shared(hashtext('audit_forwarding'));
    INSERT INTO audit_outbox (destination_id, audit_id)
        SELECT id, NEW.id FROM audit_forwarding WHERE current AND enabled;
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_logs_forward AFTER INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_forward();
