-- Send the audit log to a syslog server or SIEM. One destination at most.

CREATE TABLE audit_forwarding (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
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
    last_sent_at    TIMESTAMPTZ,
    failing_since   TIMESTAMPTZ,
    last_error      TEXT,
    -- The alert for the current outage was sent.
    alerted         BOOLEAN NOT NULL DEFAULT FALSE
);

-- Records that wait to be sent. A trigger fills it in the transaction of the
-- record itself: ids are handed out before the commit, so "everything after
-- the last id" would miss records of a slower transaction.
CREATE TABLE audit_outbox (
    audit_id        BIGINT PRIMARY KEY
);

CREATE FUNCTION audit_logs_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_forwarding WHERE enabled) THEN
        INSERT INTO audit_outbox (audit_id) VALUES (NEW.id);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_logs_forward AFTER INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_forward();
