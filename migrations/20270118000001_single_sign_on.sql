-- Single sign-on (OpenID Connect).

-- Accounts created by single sign-on have no password of their own until an
-- administrator sets one.
ALTER TABLE users ADD COLUMN has_password boolean NOT NULL DEFAULT TRUE;

-- How the session was started. The identity provider is in charge of the
-- password and the second factor of 'sso' sessions.
ALTER TABLE sessions ADD COLUMN auth_method text NOT NULL DEFAULT 'password'
    CHECK (auth_method IN ('password', 'sso'));

CREATE TABLE user_identities (
    issuer        text NOT NULL,
    subject       text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- The account was created by single sign-on, so its roles follow the
    -- groups of the provider. FALSE for a local account linked by its owner.
    managed       boolean     NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id)
);
CREATE INDEX user_identities_user_idx ON user_identities (user_id);
