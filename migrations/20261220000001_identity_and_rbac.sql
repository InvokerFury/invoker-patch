-- Sprint 1: users, roles, permissions, sessions and API tokens.

CREATE TABLE users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username            TEXT NOT NULL
        CHECK (username ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$'),
    email               TEXT CHECK (email IS NULL OR length(email) <= 254),
    display_name        TEXT CHECK (display_name IS NULL OR length(display_name) <= 128),
    password_hash       TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_username_lower_uq ON users (lower(username));
CREATE UNIQUE INDEX users_email_lower_uq ON users (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE permissions (
    code        TEXT PRIMARY KEY CHECK (code ~ '^[a-z_]+\.[a-z_]+$'),
    description TEXT NOT NULL
);

CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{2,63}$'),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 512),
    is_builtin  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX roles_name_uq ON roles (name);

CREATE TABLE role_permissions (
    role_id         UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES permissions(code) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_code)
);
CREATE INDEX role_permissions_permission_idx ON role_permissions (permission_code);

CREATE TABLE user_roles (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id    UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    granted_by UUID REFERENCES users(id) ON DELETE SET NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX user_roles_role_idx ON user_roles (role_id);

-- Browser sessions. Only the SHA-256 of the session token is stored.
CREATE TABLE sessions (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash        CHAR(64) NOT NULL,
    -- CSRF token is not a credential on its own (useless without the cookie);
    -- stored so the SPA can recover it after a page reload via /auth/me.
    csrf_token        TEXT NOT NULL,
    client_ip         INET,
    user_agent        TEXT CHECK (user_agent IS NULL OR length(user_agent) <= 512),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at   TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ
);
CREATE UNIQUE INDEX sessions_token_hash_uq ON sessions (token_hash);
CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_expiry_idx ON sessions (absolute_expires_at);

-- Long-lived API tokens for automation. Scoped to a subset of the owner's permissions.
CREATE TABLE api_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_hash   CHAR(64) NOT NULL,
    token_prefix TEXT NOT NULL,
    permissions  TEXT[] NOT NULL DEFAULT '{}',
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX api_tokens_hash_uq ON api_tokens (token_hash);
CREATE INDEX api_tokens_user_idx ON api_tokens (user_id);

-- Seed permissions. Must match `invoker_rbac::Permission` (checked by tests).
INSERT INTO permissions (code, description) VALUES
    ('users.read', 'View user accounts'),
    ('users.write', 'Create, update and disable user accounts'),
    ('roles.read', 'View roles and permissions'),
    ('roles.write', 'Create and modify custom roles'),
    ('audit.read', 'View the audit log'),
    ('settings.read', 'View platform settings'),
    ('settings.write', 'Change platform settings and secrets'),
    ('hosts.read', 'View hosts and agent status'),
    ('hosts.write', 'Edit host metadata, groups and criticality'),
    ('agents.enroll', 'Create enrollment tokens and revoke agents'),
    ('inventory.read', 'View package inventory'),
    ('cves.read', 'View CVE intelligence and source status'),
    ('cves.sync', 'Trigger CVE source synchronization'),
    ('vulnerabilities.read', 'View vulnerability assessments'),
    ('vulnerabilities.triage', 'Accept risk or change triage status'),
    ('patches.read', 'View patch jobs and history'),
    ('patches.plan', 'Create patch plans and dry-runs'),
    ('patches.approve', 'Approve patch jobs'),
    ('patches.execute', 'Execute approved patch jobs'),
    ('reboot.authorize', 'Authorize host reboots'),
    ('maintenance.write', 'Manage maintenance windows and patch policies'),
    ('notifications.read', 'View notifications and delivery history'),
    ('notifications.write', 'Manage channels and alert rules'),
    ('reports.read', 'View and export reports'),
    ('integrations.write', 'Configure external integrations');

INSERT INTO roles (name, description, is_builtin) VALUES
    ('administrator', 'Full access to every feature', TRUE),
    ('security_analyst', 'Investigate vulnerabilities, plan remediation, sync CVE sources', TRUE),
    ('patch_operator', 'Plan and execute approved patch jobs', TRUE),
    ('auditor', 'Read-only access including the audit log', TRUE);

INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r CROSS JOIN permissions p WHERE r.name = 'administrator';

INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r JOIN permissions p ON p.code = ANY (ARRAY[
    'hosts.read', 'inventory.read', 'cves.read', 'cves.sync', 'vulnerabilities.read',
    'vulnerabilities.triage', 'patches.read', 'patches.plan', 'notifications.read', 'reports.read'])
WHERE r.name = 'security_analyst';

INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r JOIN permissions p ON p.code = ANY (ARRAY[
    'hosts.read', 'inventory.read', 'cves.read', 'vulnerabilities.read', 'patches.read',
    'patches.plan', 'patches.execute', 'notifications.read'])
WHERE r.name = 'patch_operator';

INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code FROM roles r JOIN permissions p ON p.code = ANY (ARRAY[
    'users.read', 'roles.read', 'audit.read', 'settings.read', 'hosts.read', 'inventory.read',
    'cves.read', 'vulnerabilities.read', 'patches.read', 'notifications.read', 'reports.read'])
WHERE r.name = 'auditor';
