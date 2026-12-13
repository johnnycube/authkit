-- name: CreateEmailToken :exec
-- The token records the account's address and security version at issue time. created_at orders the user's tokens of a
-- purpose by issue, also when the clocks of two replicas disagree; expires_at follows the clock alone.
INSERT INTO authkit.email_tokens (token_hash, user_id, purpose, email, created_at, expires_at, security_version, previous_email, change_requested_at)
SELECT @token_hash, u.id, @purpose, @email,
       GREATEST(sqlc.arg(now)::timestamptz, (SELECT max(t.created_at) + interval '1 microsecond' FROM authkit.email_tokens t
                                             WHERE t.user_id = u.id AND t.purpose = @purpose)),
       sqlc.arg(expires_at)::timestamptz, u.security_version, u.email, sqlc.narg(change_requested_at)::timestamptz
FROM authkit.users u WHERE u.id = @user_id;

-- name: PeekEmailToken :one
SELECT * FROM authkit.email_tokens
WHERE token_hash = @token_hash AND purpose = @purpose AND used_at IS NULL AND expires_at > sqlc.arg(now)::timestamptz;

-- name: ConsumeEmailToken :one
UPDATE authkit.email_tokens SET used_at = sqlc.arg(now)::timestamptz
WHERE token_hash = @token_hash AND purpose = @purpose AND used_at IS NULL AND expires_at > sqlc.arg(now)::timestamptz
RETURNING *;

-- name: DeleteUserEmailTokens :exec
DELETE FROM authkit.email_tokens WHERE user_id = @user_id AND purpose = @purpose;

-- name: DeleteExpiredEmailTokens :execrows
DELETE FROM authkit.email_tokens WHERE expires_at <= sqlc.arg(now)::timestamptz OR used_at <= sqlc.arg(used_before)::timestamptz;

-- name: CreateFlow :exec
INSERT INTO authkit.flows (token_hash, kind, user_id, data, created_at, expires_at)
VALUES (@token_hash, @kind, sqlc.narg(user_id), @data, sqlc.arg(now)::timestamptz, sqlc.arg(expires_at)::timestamptz);

-- name: GetFlow :one
SELECT * FROM authkit.flows WHERE token_hash = @token_hash AND kind = @kind AND expires_at > sqlc.arg(now)::timestamptz;

-- name: TakeFlow :one
DELETE FROM authkit.flows WHERE token_hash = @token_hash AND kind = @kind AND expires_at > sqlc.arg(now)::timestamptz RETURNING *;

-- name: UpdateFlowData :exec
UPDATE authkit.flows SET data = @data WHERE token_hash = @token_hash;

-- name: IncrementFlowAttempts :one
UPDATE authkit.flows SET attempts = attempts + 1 WHERE token_hash = @token_hash RETURNING attempts;

-- name: DeleteFlow :exec
DELETE FROM authkit.flows WHERE token_hash = @token_hash;

-- name: DeleteUserFlows :exec
DELETE FROM authkit.flows WHERE user_id = @user_id;

-- name: DeleteExpiredFlows :execrows
DELETE FROM authkit.flows WHERE expires_at <= sqlc.arg(now)::timestamptz;

-- name: InsertAltchaUsed :execrows
INSERT INTO authkit.altcha_used (signature, expires_at) VALUES (@signature, sqlc.arg(expires_at)::timestamptz)
ON CONFLICT (signature) DO NOTHING;

-- name: DeleteExpiredAltcha :execrows
DELETE FROM authkit.altcha_used WHERE expires_at <= sqlc.arg(now)::timestamptz;

-- name: DeleteEmailTokensSince :exec
-- Deletes the user's tokens of purpose issued since the token keep, but not keep itself.
DELETE FROM authkit.email_tokens
WHERE user_id = @user_id AND purpose = @purpose AND created_at >= sqlc.arg(since)::timestamptz AND token_hash <> @keep;

-- name: GetOldestEmailTokenFor :one
-- The user's oldest open token of purpose for an address.
SELECT * FROM authkit.email_tokens
WHERE user_id = @user_id AND purpose = @purpose AND email = @email AND used_at IS NULL AND expires_at > sqlc.arg(now)::timestamptz
ORDER BY created_at LIMIT 1;
