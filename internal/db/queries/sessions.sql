-- name: CreateSession :exec
INSERT INTO authkit.sessions (id, token_hash, user_id, auth_method, user_agent, created_at, last_seen_at, expires_at, reauth_at)
VALUES (@id, @token_hash, @user_id, @auth_method, @user_agent, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz, sqlc.arg(expires_at)::timestamptz, sqlc.arg(reauth_at)::timestamptz);

-- name: GetSessionByTokenHash :one
SELECT sqlc.embed(s), sqlc.embed(u)
FROM authkit.sessions s JOIN authkit.users u ON u.id = s.user_id
WHERE s.token_hash = @token_hash AND s.expires_at > sqlc.arg(now)::timestamptz;

-- name: TouchSession :exec
UPDATE authkit.sessions SET last_seen_at = sqlc.arg(now)::timestamptz, expires_at = sqlc.arg(expires_at)::timestamptz WHERE id = @id;

-- name: SetSessionReauth :exec
UPDATE authkit.sessions SET reauth_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- name: ListUserSessions :many
SELECT * FROM authkit.sessions WHERE user_id = @user_id AND expires_at > sqlc.arg(now)::timestamptz ORDER BY last_seen_at DESC;

-- name: DeleteSession :execrows
DELETE FROM authkit.sessions WHERE id = @id AND user_id = @user_id;

-- name: DeleteSessionByTokenHash :exec
DELETE FROM authkit.sessions WHERE token_hash = @token_hash;

-- name: DeleteUserSessions :exec
DELETE FROM authkit.sessions WHERE user_id = @user_id;

-- name: DeleteUserSessionsExcept :exec
DELETE FROM authkit.sessions WHERE user_id = @user_id AND id <> @keep_id;

-- name: DeleteExpiredSessions :execrows
DELETE FROM authkit.sessions WHERE expires_at <= sqlc.arg(now)::timestamptz;
