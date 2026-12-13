# Changelog

All notable changes to authkit are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project follows
[Semantic Versioning](https://semver.org/) with the pre-1.0 rules in
[ADR 0008](docs/adr/0008-public-surface-and-stability.md). The Go module and the TypeScript client share one
version.

## [Unreleased]

## [0.1.1] - 2026-12-13

Security fixes. They break the HTTP API and the TypeScript client, although this is a patch release. The server and the
verification page have to go live together, because neither works with the older version of the other. While they
differ, a user who opens a verification link sees an error and is not verified: a server at v0.1.0 answers
`400 invalid_request` to the new page, and the new server answers `400 password_required` to the old one. The link is
not used up. Once both are live, the user opens it from the mail again, within its 24 hours. The email-change page can
follow on its own, since its request is the same. Until then it shows an error to users who are signed out or signed in
to another account.

Migrations: none.

### Security

- **Account takeover through registration.** A verification link confirmed the address together with whatever password
  was registered last. Somebody could register an address they do not own, let its owner open the link, and sign in
  with their own password; a passkey added then survived the owner's password reset. Verifying now needs the mailed
  token and the account's password ([ADR 0009](docs/adr/0009-verification-needs-the-password.md)).
- **Email change to somebody else's address.** The link to the new address confirmed the change without a session.
  Somebody could enter another person's address; if that person opened the link, the address belonged to an account the
  first one could still enter with a passkey or take back with the 7-day revert link. Confirming now needs a session of
  the account that asked ([ADR 0011](docs/adr/0011-email-change-needs-the-session.md)).
- **Blocked email revert.** Whoever moved an account could register the old address again, without verifying it. The
  owner's revert link then answered `409` and was used up. The revert now deletes an unverified account that holds the
  address, in the same transaction and with `OnUserDeleted`. A verified one still answers `409 email_in_use`, but the
  link stays valid.
- **Revert link for the wrong mailbox.** An owner who moved the account back by hand, not with the link, gave the
  address in between a revert link that outlived their own. Going back to an address with an open revert link now issues
  none and drops the links issued since; the owner's own link stays
  ([ADR 0012](docs/adr/0012-protect-the-revert-link.md)).
- **Sudo mode without a new login.** Re-authentication through a provider, and a sign-in through it, opened sudo mode
  although the provider had only used its existing session in that browser. Both now need a new login there, shown by
  `auth_time` in the ID token ([ADR 0010](docs/adr/0010-provider-logins-and-sudo-mode.md)).
- **Sudo mode with a touch.** A passkey as second factor did not have to verify the user, although it opens sudo mode.
  It now needs the PIN, the fingerprint or the face, as a sign-in without a password and the re-authentication do.
- **Requests that outlived a password reset.** A request under way while the owner reset or changed the password,
  signed out everywhere or reverted an email change could still finish: a password change replaced the new password, a
  sign-in got a session, and a passkey, a provider, TOTP or a deletion request went through. Such a request now fails
  with `401`, as with wrong credentials or without a session, and an OAuth flow with `?error=state_invalid`. A deletion
  request stops it in the same way.
- **Blocked password resets.** Requests without a proof of work used up the limit of 3 mails an hour for an address on
  `POST /auth/password/reset` and `POST /auth/verify/resend`. Only requests with an accepted ALTCHA count now, and each
  of the two has its own limit, so resends, which send nothing for a verified account, no longer block resets.
- **Email change revealed accounts.** `POST /account/email` took longer for a free address than for a taken one, and
  only a free one voided the link of an earlier request. It now answers before the work and voids the link in both
  cases; a storage failure in that work is logged instead of answered with `500`.

### Changed

- **Breaking:** `POST /auth/verify` requires `password` next to `token`. New answers: `400 password_required`,
  `401 password_mismatch` (nothing is verified, the token stays usable) and `503 server_busy`, and at most 10 attempts
  per account in 5 minutes. A client that sends only the token verifies nothing.
- **Breaking:** the TypeScript client's `verifyEmail(token)` is now `verifyEmail({ token, password })`.
- **Breaking:** `POST /auth/email/confirm` needs a session of the account that asked for the change. New answers:
  `401 unauthorized` without one and `403 wrong_account` with a session of another account. The token stays usable in
  both cases, and now also after `409 email_in_use`. The mail says that the user has to be signed in. Reverting still
  needs no session.
- **Breaking:** `POST /auth/oauth/{provider}/start` with `mode: reauth` answers `400 reauth_unsupported` for plain
  OAuth2 providers such as GitHub. With OpenID Connect providers the result page can get `?error=reauth_not_fresh`.
- **Breaking:** a sign-in through a provider no longer starts in sudo mode unless the provider confirms a new login or
  authkit checked a second factor. Setting a first password or adding a passkey right after such a sign-in answers
  `403 reauth_required`.
- A passkey as second factor needs user verification. Registering one always did, so this concerns only people whose
  device can no longer verify them, for example because the screen lock was turned off. They use a TOTP or recovery
  code, or turn it on again. Without either, an operator has to delete the passkey, since a password reset keeps it.
- The TypeScript client asks `GET /account` once when another call that needs a session answers `401 unauthorized`,
  before it reports the session as ended, and only if that answers `401` too. A change that meets a password change in
  another tab gets that answer although the session goes on; it can be repeated.
- `OnUserDeleted` also runs inside `POST /auth/email/revert` when it deletes an unverified account. An error fails the
  revert with `500`, and the link can be used again.
- `POST /auth/password/reset/confirm` answers `400 invalid_token` instead of `500` when the account is deleted at that
  moment, and the jobs report an `OnUserDeleted` that fails with `pgx.ErrNoRows` instead of skipping the user silently.
- `authkittest`: `Client.SignUp` sends the password when it verifies the address.

### Added

- Mail kind `email_changed_back` (`mail.KindEmailChangedBack`), in all languages: the notice without a link to the
  address an account leaves when it goes back to an earlier one.
- Audit event `email_verification_failed`, and `reauth_failed` also for a provider login that was not new.

### What apps have to change

- The page at `LinkVerify` asks for the password and sends it with the token; see the Astro example in the README. On
  `password_mismatch` it offers "forgot password", which sets a new password and verifies the address. Tests that post
  to `/auth/verify` send the password too.
- The page at `LinkEmailChange` needs a signed-in user. It keeps the token while the user signs in, also through a
  provider, and sends it again afterwards: on `unauthorized` it offers the sign-in, with the old address, and on
  `wrong_account` a switch to another account. It names the signed-in account and waits for a click. On another device
  the user signs in there first. The page for the revert link stays as it is.
- Apps that replace the text of `email_change_verify` through `MailOverlay` say in it that the user has to be signed in.
  Apps that replace `email_change_notice` also replace `email_changed_back`, the same notice without a link.
- Apps with OAuth providers show texts for `reauth_unsupported` and `reauth_not_fresh`, and offer users who have no
  password, passkey or TOTP a password reset by mail. After it they sign in with the password and can delete the
  account, add a passkey or change the address. This concerns every user who signed up through GitHub or Google.

### Accounts that may be affected

Unverified accounts need no action. A takeover through registration leaves no certain trace: the other person has
access until the owner resets the password, and after that only through a sign-in method they added or an address they
changed. This lists every verified password account with another sign-in method. Look first at accounts with
`credentials_changed` (a password reset or change, sign out everywhere or an email revert happened) whose method was
added soon after `email_verified_at`:

```sql
SELECT u.id, u.email, u.email_verified_at, u.last_login_at, u.security_version > 0 AS credentials_changed,
       m.kind, m.name, m.added_at, m.last_used_at
FROM authkit.users u
JOIN (
  SELECT user_id, 'passkey' AS kind, name, created_at AS added_at, last_used_at FROM authkit.webauthn_credentials
  UNION ALL
  SELECT user_id, 'provider', provider || ' ' || email, created_at, last_used_at FROM authkit.oauth_identities
  UNION ALL
  SELECT id, 'totp', '', totp_enabled_at, NULL FROM authkit.users WHERE totp_enabled_at IS NOT NULL
) m ON m.user_id = u.id
WHERE u.password_hash IS NOT NULL AND u.email_verified_at IS NOT NULL
ORDER BY credentials_changed DESC, m.added_at - u.email_verified_at;
```

The list also holds ordinary accounts. In the audit log, look for users with `password_reset` after `passkey_added`,
`identity_linked`, `totp_enabled` or `email_changed`, and ask the owner whether the method is theirs.

An email change sets `email_verified_at` anew, so a method of a moved account can be older than it. The address of a
moved account may be the other person's: an answer from it does not prove who the owner is. For 7 days after a change
the old address is in `authkit.email_tokens` (`purpose = 'email_revert'`, column `email`); later, look in your own
records. Revert links from before the update stay valid for their 7 days, also in the hands of somebody who moved their
account to another person's address; deleting them would lock out owners who need them.

If the method is not the owner's, the owner resets the password, which ends every session, and removes the method in
the account settings. An owner who is asked for a passkey or a code they do not have cannot get there. Remove it for
them:

```sql
DELETE FROM authkit.webauthn_credentials WHERE id = '…'; -- the other person's passkey

UPDATE authkit.users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = '…';
DELETE FROM authkit.recovery_codes WHERE user_id = '…';
```

To remove a whole account, mark it for deletion instead of deleting its rows. The hourly job then deletes it after
`DeletionGrace` and runs `OnUserDeleted`; until then, whoever can sign in to it can also restore it:

```sql
UPDATE authkit.users SET deletion_requested_at = now() WHERE id = '…';
```

## [0.1.0] - 2026-11-29

First public release.

Migrations: `00001_init` (schema `authkit`).

### Added

- Go library with HTTP handlers under `/auth/*` and `/account/*` for `net/http`: registration with ALTCHA and email
  verification, password login, passkeys (passwordless and as second factor), TOTP with recovery codes, generic
  OAuth2/OIDC providers with explicit account linking and a `GitHub` preset, sudo mode (re-authentication window),
  session list and revocation, password reset and change, email change with a revert link that evicts whoever
  changed the address, grace-period deletion with restore, and a GDPR data export. A successful login returns the
  full account.
- Server-side opaque sessions in a `__Host-` cookie, stored as keyed hashes: 30 days sliding, at most
  `SessionMaxAge` (90 days) after login.
- Session middleware (`RequireUser`, `OptionalUser`, `UserFromContext`), credentialed CORS for one frontend origin,
  CSRF and Origin protection, security headers, client IP resolution behind trusted proxies.
- Abuse protection without account lockout: per-IP rate limits (IPv6 by /64), ALTCHA after repeated failures, a
  doubling per-IP delay for password logins, a per-account escalation for second-factor failures, bounded argon2id
  hashing (`MaxConcurrentHashes`, `HashQueueTimeout`, `503 server_busy`) and response timing that does not reveal
  whether an account exists.
- Embedded goose migrations for schema `authkit`, `MigrateFS` for the host's own schema, purge and cleanup jobs
  under an advisory lock that isolate failing users (`JobReport.PurgeFailed`).
- Lifecycle hooks in the account transactions (`OnUserCreated`, `OnDeletionRequested`, `OnDeletionCancelled`,
  `OnUserDeleted`, `Export`) and `Deps.Observer` for audit events, mail delivery and job runs.
- `LoadEnv` loads `Config` and `mail.SMTPConfig` from environment variables; `DEV_INSECURE_COOKIES` and
  `DEV_DISABLE_RATE_LIMITS` for local development and end-to-end suites.
- `mail` package: `Mailer` port, SMTP adapter (go-mail), transactional mails in en, de, fr, es, it, pt, ja, nb and
  zh as HTML and plain text, brandable and overridable per kind and language.
- `ratelimit` package: `Limiter` and `FailureCounter` ports with in-process adapters and `Unlimited`.
- `authkittest` package: recording mailer with link and token extraction, manual clock, a protocol client (Origin,
  CSRF, ALTCHA, `SignUp`, `Login`) and `CreateUser` / `Session` fixtures.
- OpenAPI 3.1 description of every endpoint in `api/openapi.yaml`.
- TypeScript client `@johnnycube/authkit-client`: typed methods for every endpoint, automatic CSRF handling (sent to
  the API origin only), passkey ceremonies, ALTCHA solving, a session store that works as a Svelte store and in plain
  JavaScript, and helpers for mail-link and OAuth result pages. Distributed as a tarball on the GitHub release,
  signed with cosign (keyless), with an SBOM and SLSA provenance.

[Unreleased]: https://github.com/johnnycube/authkit/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/johnnycube/authkit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/johnnycube/authkit/releases/tag/v0.1.0
