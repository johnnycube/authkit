-- name: DeleteRecoveryCodes :exec
DELETE FROM authkit.recovery_codes WHERE user_id = @user_id;

-- name: InsertRecoveryCode :exec
INSERT INTO authkit.recovery_codes (user_id, code_hash) VALUES (@user_id, @code_hash);

-- name: UseRecoveryCode :execrows
UPDATE authkit.recovery_codes SET used_at = sqlc.arg(now)::timestamptz
WHERE user_id = @user_id AND code_hash = @code_hash AND used_at IS NULL;

-- name: CountUnusedRecoveryCodes :one
SELECT count(*) FROM authkit.recovery_codes WHERE user_id = @user_id AND used_at IS NULL;

-- name: CreateWebAuthnCredential :exec
INSERT INTO authkit.webauthn_credentials (id, user_id, credential_id, name, data, created_at)
VALUES (@id, @user_id, @credential_id, @name, @data, sqlc.arg(now)::timestamptz);

-- name: ListWebAuthnCredentials :many
SELECT * FROM authkit.webauthn_credentials WHERE user_id = @user_id ORDER BY created_at;

-- name: UpdateWebAuthnCredentialData :exec
UPDATE authkit.webauthn_credentials SET data = @data, last_used_at = sqlc.arg(now)::timestamptz WHERE credential_id = @credential_id;

-- name: RenameWebAuthnCredential :execrows
UPDATE authkit.webauthn_credentials SET name = @name WHERE id = @id AND user_id = @user_id;

-- name: DeleteWebAuthnCredential :execrows
DELETE FROM authkit.webauthn_credentials WHERE id = @id AND user_id = @user_id;

-- name: CreateOAuthIdentity :exec
INSERT INTO authkit.oauth_identities (id, user_id, provider, subject, email, created_at, last_used_at)
VALUES (@id, @user_id, @provider, @subject, @email, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz);

-- name: GetOAuthIdentity :one
SELECT * FROM authkit.oauth_identities WHERE provider = @provider AND subject = @subject;

-- name: ListOAuthIdentities :many
SELECT * FROM authkit.oauth_identities WHERE user_id = @user_id ORDER BY created_at;

-- name: TouchOAuthIdentity :execrows
UPDATE authkit.oauth_identities SET last_used_at = sqlc.arg(now)::timestamptz, email = @email WHERE id = @id;

-- name: DeleteOAuthIdentity :execrows
DELETE FROM authkit.oauth_identities WHERE id = @id AND user_id = @user_id;

-- name: DeleteWebAuthnCredentialsCreatedAfter :execrows
DELETE FROM authkit.webauthn_credentials WHERE user_id = @user_id AND created_at >= sqlc.arg(after)::timestamptz;

-- name: DeleteUserWebAuthnCredentials :exec
DELETE FROM authkit.webauthn_credentials WHERE user_id = @user_id;

-- name: DeleteOAuthIdentitiesCreatedAfter :execrows
DELETE FROM authkit.oauth_identities WHERE user_id = @user_id AND created_at >= sqlc.arg(after)::timestamptz;

-- name: DeleteUserOAuthIdentities :exec
DELETE FROM authkit.oauth_identities WHERE user_id = @user_id;
