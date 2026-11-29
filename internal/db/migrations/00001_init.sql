-- +goose Up
CREATE SCHEMA IF NOT EXISTS authkit;

CREATE TABLE authkit.users (
    id                    uuid PRIMARY KEY,
    email                 text        NOT NULL,
    email_verified_at     timestamptz,
    password_hash         text,
    language              text        NOT NULL,
    -- Bumped by password reset/change, logout-all and email revert; email tokens record it at issue time.
    security_version      bigint      NOT NULL DEFAULT 0,
    totp_secret           bytea,
    totp_enabled_at       timestamptz,
    totp_last_step        bigint      NOT NULL DEFAULT 0,
    deletion_requested_at timestamptz,
    last_login_at         timestamptz,
    -- Failed second-factor attempts; the counter decays after a day without failures.
    mfa_failures          integer     NOT NULL DEFAULT 0,
    mfa_failed_at         timestamptz,
    created_at            timestamptz NOT NULL,
    updated_at            timestamptz NOT NULL
);
CREATE UNIQUE INDEX users_email_key ON authkit.users (email);
CREATE INDEX users_unverified_idx ON authkit.users (created_at) WHERE email_verified_at IS NULL;
CREATE INDEX users_deletion_idx ON authkit.users (deletion_requested_at) WHERE deletion_requested_at IS NOT NULL;

CREATE TABLE authkit.sessions (
    id           uuid PRIMARY KEY,
    token_hash   bytea       NOT NULL UNIQUE,
    user_id      uuid        NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    auth_method  text        NOT NULL,
    user_agent   text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    reauth_at    timestamptz NOT NULL
);
CREATE INDEX sessions_user_idx ON authkit.sessions (user_id);
CREATE INDEX sessions_expires_idx ON authkit.sessions (expires_at);

CREATE TABLE authkit.email_tokens (
    token_hash bytea PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    purpose    text        NOT NULL CHECK (purpose IN ('verify', 'reset', 'email_change', 'email_revert', 'deletion_cancel')),
    email      text        NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    security_version    bigint NOT NULL DEFAULT 0,
    previous_email      text,
    change_requested_at timestamptz
);
CREATE INDEX email_tokens_user_idx ON authkit.email_tokens (user_id, purpose);
CREATE INDEX email_tokens_expires_idx ON authkit.email_tokens (expires_at);

CREATE TABLE authkit.flows (
    token_hash bytea PRIMARY KEY,
    kind       text        NOT NULL,
    user_id    uuid REFERENCES authkit.users (id) ON DELETE CASCADE,
    data       jsonb       NOT NULL DEFAULT '{}',
    attempts   integer     NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX flows_expires_idx ON authkit.flows (expires_at);
CREATE INDEX flows_user_idx ON authkit.flows (user_id);

CREATE TABLE authkit.recovery_codes (
    user_id   uuid  NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE authkit.webauthn_credentials (
    id            uuid PRIMARY KEY,
    user_id       uuid        NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    credential_id bytea       NOT NULL UNIQUE,
    name          text        NOT NULL,
    data          jsonb       NOT NULL,
    created_at    timestamptz NOT NULL,
    last_used_at  timestamptz
);
CREATE INDEX webauthn_credentials_user_idx ON authkit.webauthn_credentials (user_id);

CREATE TABLE authkit.oauth_identities (
    id           uuid PRIMARY KEY,
    user_id      uuid        NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    provider     text        NOT NULL,
    subject      text        NOT NULL,
    email        text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    last_used_at timestamptz,
    UNIQUE (provider, subject)
);
CREATE INDEX oauth_identities_user_idx ON authkit.oauth_identities (user_id);

CREATE TABLE authkit.altcha_used (
    signature  text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE authkit.altcha_used;
DROP TABLE authkit.oauth_identities;
DROP TABLE authkit.webauthn_credentials;
DROP TABLE authkit.recovery_codes;
DROP TABLE authkit.flows;
DROP TABLE authkit.email_tokens;
DROP TABLE authkit.sessions;
DROP TABLE authkit.users;
