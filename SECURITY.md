# Security policy

## Supported versions

Security fixes go into the latest release. authkit is pre-1.0, so please upgrade to the newest version before
reporting.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through GitHub's
[private vulnerability reporting](https://github.com/johnnycube/authkit/security/advisories/new) instead.

Include what you found, how to reproduce it and which version you used (the endpoint or function, the requests in
order). You will get an answer within a week. Once a fix is released, the advisory is published with credit to you,
unless you prefer otherwise.

Vulnerabilities in an application that embeds authkit belong to that application, unless authkit's code or
documented defaults cause them.

## Scope

Of particular interest:

- Authentication bypasses: sessions, second factors, passkeys, OAuth state, nonce and PKCE, sudo mode
- Account takeover through email change, password reset, account linking or deletion and restore
- Account enumeration through responses or timing
- CSRF, Origin and CORS handling, cookie attributes
- Token handling: generation, storage at rest, single use, expiry
- Rate limits, ALTCHA and the hashing queue as protection against brute force and denial of service
- Secrets or tokens showing up in logs, mails, URLs or the data export
- The TypeScript client: where it sends the CSRF token and credentials
- Release integrity: the client tarball, its signatures, SBOM and provenance

See [docs/security.md](docs/security.md) for the threat model and the guarantees authkit makes.
