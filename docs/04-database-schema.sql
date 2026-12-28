-- =============================================================================
-- auth-service — PostgreSQL 16 Schema, Indexes, Seed SQL & Reference Queries
-- Source of truth mirrored into prisma/schema.prisma in Phase 1.
-- 13 tables total. All timestamps are UTC TIMESTAMPTZ.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. users
-- -----------------------------------------------------------------------------
CREATE TABLE users (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    email             VARCHAR(255) NOT NULL,
    password_hash     TEXT,                                 -- NULL for OIDC-only accounts
    display_name      VARCHAR(120) NOT NULL,
    status            VARCHAR(20)  NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'suspended')),
    email_verified_at TIMESTAMPTZ,
    token_version     INTEGER      NOT NULL DEFAULT 1,      -- bumped on password reset / suspend
    last_login_at     TIMESTAMPTZ,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_email_lowercase CHECK (email = lower(email))
);

CREATE INDEX idx_users_status_created ON users (status, created_at DESC);

-- -----------------------------------------------------------------------------
-- 2. oauth_accounts (provider-agnostic; ready for GitHub / additional OIDC)
-- -----------------------------------------------------------------------------
CREATE TABLE oauth_accounts (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider          VARCHAR(50)  NOT NULL CHECK (provider IN ('google', 'github')),
    provider_user_id  VARCHAR(255) NOT NULL,
    provider_email    VARCHAR(255),
    email_verified    BOOLEAN      NOT NULL DEFAULT false,
    linked_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_oauth_provider_user UNIQUE (provider, provider_user_id),
    CONSTRAINT uq_oauth_user_provider UNIQUE (user_id, provider)
);

CREATE INDEX idx_oauth_accounts_user_id ON oauth_accounts (user_id);

-- -----------------------------------------------------------------------------
-- 3. sessions (1:1 with a refresh-token rotation chain; no redundant family_id)
-- -----------------------------------------------------------------------------
CREATE TABLE sessions (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    ip_address     VARCHAR(45),                             -- IPv4 / IPv6
    user_agent     VARCHAR(512),
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ  NOT NULL,
    revoked_at     TIMESTAMPTZ,
    revoke_reason  VARCHAR(64)
);

-- Fast active session listing per user
CREATE INDEX idx_sessions_user_active
    ON sessions (user_id, last_used_at DESC)
    WHERE revoked_at IS NULL;

-- Cleanup sweep for expired sessions
CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

-- -----------------------------------------------------------------------------
-- 4. refresh_tokens (opaque tokens stored strictly as SHA-256 hex digests)
-- -----------------------------------------------------------------------------
CREATE TABLE refresh_tokens (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id      UUID         NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    user_id         UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash      CHAR(64)     NOT NULL,                  -- lowercase SHA-256 hex
    replaced_by_id  UUID         REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    used_at         TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoke_reason   VARCHAR(64),
    expires_at      TIMESTAMPTZ  NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_refresh_tokens_hash UNIQUE (token_hash)
);

-- Bulk chain revocation on refresh token reuse detection
CREATE INDEX idx_refresh_tokens_session_active
    ON refresh_tokens (session_id)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);

-- -----------------------------------------------------------------------------
-- 5. scopes (dynamic rank-ordered access boundaries; no hardcoded enum)
-- -----------------------------------------------------------------------------
CREATE TABLE scopes (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(50)  NOT NULL,                      -- e.g. 'own', 'team', 'department', 'all'
    rank        INTEGER      NOT NULL,                      -- gaps (10, 20, 100) allow inserts without renumbering
    description VARCHAR(255) NOT NULL DEFAULT '',
    is_system   BOOLEAN      NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_scopes_code UNIQUE (code),
    CONSTRAINT uq_scopes_rank UNIQUE (rank),
    CONSTRAINT chk_scopes_rank_positive CHECK (rank > 0)
);

-- -----------------------------------------------------------------------------
-- 6. roles
-- -----------------------------------------------------------------------------
CREATE TABLE roles (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(64)  NOT NULL,
    description VARCHAR(255) NOT NULL DEFAULT '',
    is_system   BOOLEAN      NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_roles_name UNIQUE (name)
);

-- -----------------------------------------------------------------------------
-- 7. permissions (pure resource:action capabilities, decoupled from scope)
-- -----------------------------------------------------------------------------
CREATE TABLE permissions (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(100) NOT NULL,                      -- e.g. 'users:read', 'roles:manage'
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_permissions_code UNIQUE (code)
);

-- -----------------------------------------------------------------------------
-- 8. role_permissions (effect + dynamic scope per role/permission grant)
-- -----------------------------------------------------------------------------
CREATE TABLE role_permissions (
    role_id       UUID        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id UUID        NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    effect        VARCHAR(10) NOT NULL DEFAULT 'allow'
                  CHECK (effect IN ('allow', 'deny')),
    scope_id      UUID        NOT NULL REFERENCES scopes (id) ON DELETE RESTRICT,
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, permission_id)
);

CREATE INDEX idx_role_permissions_permission_id ON role_permissions (permission_id);
CREATE INDEX idx_role_permissions_scope_id ON role_permissions (scope_id);

-- -----------------------------------------------------------------------------
-- 9. user_roles (multi-role mapping resolved by PermissionResolver)
-- -----------------------------------------------------------------------------
CREATE TABLE user_roles (
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id     UUID        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    assigned_by UUID        REFERENCES users (id) ON DELETE SET NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX idx_user_roles_role_id ON user_roles (role_id);

-- -----------------------------------------------------------------------------
-- 10. teams (backs built-in 'team' scope evaluator in auth-service)
-- -----------------------------------------------------------------------------
CREATE TABLE teams (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_teams_name UNIQUE (name)
);

-- -----------------------------------------------------------------------------
-- 11. team_members
-- -----------------------------------------------------------------------------
CREATE TABLE team_members (
    team_id   UUID        NOT NULL REFERENCES teams (id) ON DELETE CASCADE,
    user_id   UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX idx_team_members_user_id ON team_members (user_id);

-- -----------------------------------------------------------------------------
-- 12. verification_tokens (email verification & password reset)
-- -----------------------------------------------------------------------------
CREATE TABLE verification_tokens (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    type       VARCHAR(32) NOT NULL CHECK (type IN ('email_verify', 'password_reset')),
    token_hash CHAR(64)    NOT NULL,                        -- lowercase SHA-256 hex
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_verification_tokens_hash UNIQUE (token_hash)
);

CREATE INDEX idx_verification_tokens_user_type_active
    ON verification_tokens (user_id, type)
    WHERE used_at IS NULL;

CREATE INDEX idx_verification_tokens_expires_at ON verification_tokens (expires_at);

-- -----------------------------------------------------------------------------
-- 13. audit_logs (immutable security event log; keyset-paginated by id/time)
-- -----------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id          BIGSERIAL    PRIMARY KEY,                   -- monotonic cursor for keyset paging
    actor_id    UUID         REFERENCES users (id) ON DELETE SET NULL,
    target_id   UUID,
    action      VARCHAR(64)  NOT NULL,                      -- e.g. 'LOGIN_SUCCESS', 'TOKEN_REUSE_DETECTED'
    ip_address  VARCHAR(45),
    user_agent  VARCHAR(512),
    request_id  VARCHAR(64),
    metadata    JSONB        NOT NULL DEFAULT '{}'::jsonb,  -- strictly sanitized (no secrets/tokens)
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_logs_created_id ON audit_logs (created_at DESC, id DESC);
CREATE INDEX idx_audit_logs_actor_id ON audit_logs (actor_id, id DESC);
CREATE INDEX idx_audit_logs_action_id ON audit_logs (action, id DESC);

-- =============================================================================
-- Seed Data: Dynamic Scopes, System Roles & Scoped Permissions (idempotent)
-- =============================================================================
INSERT INTO scopes (code, rank, description, is_system) VALUES
    ('own',  10,  'Access limited to the caller''s own records',        true),
    ('team', 20,  'Access limited to members sharing a team',           true),
    ('all',  100, 'Unrestricted access across all records',             true)
ON CONFLICT (code) DO NOTHING;

INSERT INTO roles (name, description, is_system) VALUES
    ('user',    'Standard authenticated account (own scope)',              true),
    ('manager', 'Team-scoped visibility over users, sessions & audit',     true),
    ('admin',   'Full RBAC, scope, team, user, session & audit admin',     true)
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (code, description) VALUES
    ('users:read',      'View user profiles and list users'),
    ('users:write',     'Suspend/activate users and modify accounts'),
    ('sessions:read',   'View active sessions'),
    ('sessions:revoke', 'Revoke sessions'),
    ('roles:manage',    'Manage scopes, teams, roles, permissions, and user role grants'),
    ('audit:read',      'Read security audit logs')
ON CONFLICT (code) DO NOTHING;

-- user: own scope on self-service user/session capabilities
INSERT INTO role_permissions (role_id, permission_id, effect, scope_id)
SELECT r.id, p.id, 'allow', s.id
FROM roles r
JOIN permissions p ON p.code IN ('users:read', 'sessions:read', 'sessions:revoke')
JOIN scopes s ON s.code = 'own'
WHERE r.name = 'user'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- manager: team scope on user/session/audit capabilities
INSERT INTO role_permissions (role_id, permission_id, effect, scope_id)
SELECT r.id, p.id, 'allow', s.id
FROM roles r
JOIN permissions p ON p.code IN ('users:read', 'sessions:read', 'sessions:revoke', 'audit:read')
JOIN scopes s ON s.code = 'team'
WHERE r.name = 'manager'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- admin: all scope across all baseline permissions
INSERT INTO role_permissions (role_id, permission_id, effect, scope_id)
SELECT r.id, p.id, 'allow', s.id
FROM roles r
CROSS JOIN permissions p
JOIN scopes s ON s.code = 'all'
WHERE r.name = 'admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- =============================================================================
-- Reference Queries (Documented for Repository Implementation)
-- =============================================================================

-- 1. Atomic refresh-token lookup with single-row lock (inside prisma.$transaction)
-- SELECT id, session_id, user_id, token_hash,
--        used_at, revoked_at, expires_at
-- FROM refresh_tokens
-- WHERE token_hash = $1
-- FOR UPDATE;

-- 2. Session-wide token-chain revocation on refresh token reuse detection
-- UPDATE refresh_tokens
-- SET revoked_at = now(), revoke_reason = 'reuse_detected'
-- WHERE session_id = $1 AND revoked_at IS NULL;
--
-- UPDATE sessions
-- SET revoked_at = now(), revoke_reason = 'reuse_detected'
-- WHERE id = $1 AND revoked_at IS NULL;

-- 3. Load raw multi-role grants for PermissionResolver (on Redis cache miss)
-- SELECT r.name AS role_name,
--        p.code AS permission_code,
--        rp.effect,
--        s.code AS scope_code,
--        s.rank AS scope_rank
-- FROM user_roles ur
-- JOIN roles r            ON r.id = ur.role_id
-- JOIN role_permissions rp ON rp.role_id = r.id
-- JOIN permissions p      ON p.id = rp.permission_id
-- JOIN scopes s           ON s.id = rp.scope_id
-- WHERE ur.user_id = $1;

-- 4. Resolve team-member user IDs for built-in 'team' ScopeEvaluator
-- SELECT DISTINCT tm_peer.user_id
-- FROM team_members tm_actor
-- JOIN team_members tm_peer ON tm_peer.team_id = tm_actor.team_id
-- WHERE tm_actor.user_id = $1;

-- 5. Bounded keyset cleanup sweep for expired refresh tokens (cron/maintenance)
-- DELETE FROM refresh_tokens
-- WHERE id IN (
--     SELECT id
--     FROM refresh_tokens
--     WHERE expires_at < now() - interval '7 days'
--     ORDER BY id
--     LIMIT 1000
-- );
