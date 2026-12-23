-- Two-factor login (TOTP, RFC 6238) with one-time recovery codes.
CREATE TABLE user_totp (
    user_id      uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    -- Sealed with the secrets master key.
    secret       text        NOT NULL,
    -- NULL while the user has not entered a first code yet.
    confirmed_at timestamptz,
    -- Time step of the last accepted code; a code works only once.
    last_step    bigint      NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_recovery_codes (
    user_id   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- SHA-256 of the code.
    code_hash text NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);
