# Architecture decision records

Significant decisions about authkit's design and security model, each with context, decision and consequences.
A change to a recorded decision gets a new ADR that supersedes the old one.

| ADR | Decision |
|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions |
| [0002](0002-server-side-sessions-over-jwt.md) | Server-side opaque sessions instead of JWTs |
| [0003](0003-explicit-account-linking.md) | OAuth identities are linked explicitly, never by email |
| [0004](0004-grace-period-deletion.md) | Deletion locks at once and purges after a grace period |
| [0005](0005-schema-ownership.md) | authkit owns the Postgres schema `authkit`; expand/contract migrations |
| [0006](0006-email-change-and-revert.md) | The revert link of an email change evicts whoever changed it |
| [0007](0007-oauth-verified-email.md) | OAuth creates accounts only from provider-verified addresses |
| [0008](0008-public-surface-and-stability.md) | Public surface and stability |
| [0009](0009-verification-needs-the-password.md) | Verifying an address needs the password |
| [0010](0010-provider-logins-and-sudo-mode.md) | A provider login opens sudo mode only when it is fresh |
| [0011](0011-email-change-needs-the-session.md) | Confirming an email change needs the session that asked for it |
| [0012](0012-protect-the-revert-link.md) | Nothing blocks or outlives the owner's revert link |
