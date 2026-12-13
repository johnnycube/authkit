-- name: CreateUser :one
INSERT INTO authkit.users (id, email, email_verified_at, password_hash, language, created_at, updated_at)
VALUES (@id, @email, sqlc.narg(email_verified_at), sqlc.narg(password_hash), @language, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM authkit.users WHERE id = @id;

-- name: GetUserByEmail :one
SELECT * FROM authkit.users WHERE email = @email;

-- name: UpdateUnverifiedRegistration :execrows
UPDATE authkit.users SET password_hash = @password_hash, language = @language, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND email_verified_at IS NULL;

-- name: MarkEmailVerified :execrows
UPDATE authkit.users SET email_verified_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND email_verified_at IS NULL AND email = @email;

-- name: VerifyEmailWithPassword :execrows
-- Only while password_hash is still the one the caller compared: a registration in between replaces it.
UPDATE authkit.users SET email_verified_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND email_verified_at IS NULL AND email = @email AND password_hash = @password_hash;

-- name: UpdateUserPassword :exec
UPDATE authkit.users SET password_hash = @password_hash, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: UpdateUserEmail :exec
UPDATE authkit.users SET email = @email, email_verified_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: UpdateUserLanguage :exec
UPDATE authkit.users SET language = @language, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: SetLastLogin :exec
UPDATE authkit.users SET last_login_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: SetTOTPPending :execrows
UPDATE authkit.users SET totp_secret = @totp_secret, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND totp_enabled_at IS NULL;

-- name: EnableTOTP :execrows
UPDATE authkit.users SET totp_enabled_at = sqlc.arg(now)::timestamptz, totp_last_step = @step, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND totp_enabled_at IS NULL AND totp_secret IS NOT NULL;

-- name: AdvanceTOTPStep :execrows
UPDATE authkit.users SET totp_last_step = @step WHERE id = @id AND totp_last_step < @step;

-- name: DisableTOTP :exec
UPDATE authkit.users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: RequestDeletion :execrows
UPDATE authkit.users SET deletion_requested_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND deletion_requested_at IS NULL;

-- name: CancelDeletion :execrows
UPDATE authkit.users SET deletion_requested_at = NULL, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND deletion_requested_at IS NOT NULL;

-- name: ListUnverifiedBefore :many
SELECT * FROM authkit.users
WHERE email_verified_at IS NULL AND created_at < sqlc.arg(before)::timestamptz
  AND (created_at, id) > (sqlc.arg(after_at)::timestamptz, sqlc.arg(after_id)::uuid)
ORDER BY created_at, id LIMIT @max_rows;

-- name: ListDeletionDueBefore :many
SELECT * FROM authkit.users
WHERE deletion_requested_at IS NOT NULL AND deletion_requested_at < sqlc.arg(before)::timestamptz
  AND (deletion_requested_at, id) > (sqlc.arg(after_at)::timestamptz, sqlc.arg(after_id)::uuid)
ORDER BY deletion_requested_at, id LIMIT @max_rows;

-- name: LockUser :one
-- Serializes the writers of one account. Unlike FOR UPDATE it lets others insert rows that reference the user, which
-- the host does in transactions of its own.
SELECT * FROM authkit.users WHERE id = @id FOR NO KEY UPDATE;

-- name: LockUserForPurge :one
SELECT * FROM authkit.users WHERE id = @id FOR UPDATE;

-- name: DeleteUser :execrows
DELETE FROM authkit.users WHERE id = @id;

-- name: BumpSecurityVersion :exec
UPDATE authkit.users SET security_version = security_version + 1, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: DisableTOTPEnabledAfter :execrows
UPDATE authkit.users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND totp_enabled_at >= sqlc.arg(after)::timestamptz;

-- name: RecordMFAFailure :one
UPDATE authkit.users SET
    mfa_failures = CASE WHEN mfa_failed_at IS NULL OR mfa_failed_at < sqlc.arg(decay_before)::timestamptz THEN 1 ELSE mfa_failures + 1 END,
    mfa_failed_at = sqlc.arg(now)::timestamptz
WHERE id = @id
RETURNING mfa_failures;

-- name: ResetMFAFailures :exec
UPDATE authkit.users SET mfa_failures = 0, mfa_failed_at = NULL WHERE id = @id AND mfa_failures > 0;
