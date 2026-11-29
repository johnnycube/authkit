# 4. Account deletion with a 14-day grace period

Date: 2026-11-28 · Status: accepted

## Context

Deletion must be effective at once from the user's point of view (GDPR Art. 17), but accidental or malicious
requests (a hijacked session) should be recoverable for a short time.

## Decision

- `POST /account/deletion` needs sudo mode. It sets `deletion_requested_at`, revokes every session, runs
  `OnDeletionRequested` in the same transaction (projects hide public data there) and mails a cancel link valid for
  the grace period.
- During the grace period the account cannot hold sessions. A successful login (all factors) answers
  `restore_required`; `POST /auth/login/restore` cancels the deletion. The mailed link cancels it without signing in.
- After 14 days the purge job deletes the user in a transaction that first runs `OnUserDeleted`; host rows cascade.
  A final confirmation mail follows the commit.
- Unverified accounts are purged the same way after 7 days, without mail.

## Consequences

Data stays in Postgres up to 14 days after the request, plus the backup retention the privacy policies state.
Projects must make data of users with `DeletionRequestedAt` invisible to others via the hook.
