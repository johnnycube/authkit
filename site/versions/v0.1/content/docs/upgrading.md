---
title: Stability and upgrades
linkTitle: Stability and upgrades
description: What a release of authkit for Go may change before 1.0, how to upgrade the module and the client together, and what 0.1.1 changes for your pages.
weight: 210
---

authkit follows [Semantic Versioning](https://semver.org/) with the rules for versions below 1.0: a minor release such
as 0.2.0 may break your code, a patch release does not, unless a security fix leaves no other way. That was so in
[0.1.1](#v0-1-1). The [changelog](https://github.com/johnnycube/authkit/blob/main/CHANGELOG.md) names every breaking
change.

## What counts as public

| Part | Public |
| --- | --- |
| Exported Go API of `authkit`, `mail`, `ratelimit` and `authkittest` | yes |
| Names of the [environment variables](/docs/configuration/) | yes |
| The [HTTP API](/docs/http-api/): paths, bodies, error codes | yes |
| The [TypeScript client](/docs/typescript-client/) | yes |
| The kinds of [mail](/docs/mail/#kinds). A new kind is no breaking change. | yes |
| The tables in the schema `authkit`, except `users(id)` as the target of your foreign keys | no |
| Packages under `internal/` | no |
| The text of log messages | not promised |

Types of pgx v5 and go-envconfig v2 are part of the Go API. A change to a new major version of either is a breaking
change of authkit. [ADR
8](https://github.com/johnnycube/authkit/blob/main/docs/adr/0008-public-surface-and-stability.md) has the details.

## Upgrade

1. Read the changelog from your version to the new one. Each release names its migrations.
2. Update the module and the client together. They have the same version number:

   ```sh
   go get github.com/johnnycube/authkit@vX.Y.Z
   npm install https://github.com/johnnycube/authkit/releases/download/vX.Y.Z/johnnycube-authkit-client-X.Y.Z.tgz
   ```

3. Run your tests and deploy. `authkit.Migrate` changes the schema at the start.

Deploy the service before the frontend. An older client works with a newer server of the same minor version, unless the
changelog says otherwise, as it does for 0.1.1.

## From 0.1.0 to 0.1.1 {#v0-1-1}

0.1.1 closes ways to take over an account, so upgrade soon. It has no migration, and the Go API only gains the mail kind
`mail.KindEmailChangedBack`. The HTTP API and the TypeScript client change, and your pages with them. The
[changelog](https://github.com/johnnycube/authkit/blob/v0.1.1/CHANGELOG.md#011---2026-12-13) describes every fix.

### Put the server and the verification page live together {#together}

The page at `/verify` has to send the password with the token. Neither side works with the older version of the other:

| Server | Page | Answer to the page |
| --- | --- | --- |
| 0.1.0 | new | `400 invalid_request` |
| 0.1.1 | old | `400 password_required` |

In between, nobody can confirm an address. The links are not used up: once both are live, the user opens the link from
the mail again, within its 24 hours. Replace all replicas at once rather than over hours, because an old one still
follows the old rules. A sign-in that waits for its second factor during the deployment may have to start again.

The page for a new address can follow later, since its request is the same. Until then it shows an error to users who
are signed out or signed in to another account.

### What to change in your app {#changes}

| Where | Change |
| --- | --- |
| Page at `LinkVerify`, `/verify` | Ask for the password and call [`verifyEmail({ token, password })`](/docs/typescript-client/#links) instead of `verifyEmail(token)`. On `password_mismatch`, offer "forgot password". |
| Page at `LinkEmailChange`, `/email-change` | Let the user sign in on `unauthorized` and switch the account on `wrong_account`, keep the token until then, name the signed-in account, and wait for a click. There is [an example](/docs/email-change/#confirm). The page at `/email-revert` stays as it is. |
| Settings, with OAuth providers | A sign-in through a provider usually [no longer opens sudo mode](/docs/oauth/#sudo). Show texts for `reauth_unsupported` and `reauth_not_fresh`, and offer users without password, passkey and TOTP a password by mail. This concerns everybody who signed up through GitHub or Google. |
| `MailOverlay` | A text of your own for `email_change_verify` has to say that the user must be signed in. If you replace `email_change_notice`, replace [`email_changed_back`](/docs/mail/#kinds) too. |
| `OnUserDeleted` | It can also run inside `POST /auth/email/revert`, and an error there fails that request. |
| Tests | Requests to `/auth/verify` need the password. `Client.SignUp` in `authkittest` sends it. |

A passkey as second factor now needs the PIN, the fingerprint or the face. Users whose device cannot verify them any
more take a TOTP or recovery code, or turn the screen lock on again. For those who have neither, an operator has to
[delete the passkey](/docs/passkeys/#lost).

### Look for accounts that may be affected {#affected}

The changelog has an SQL query that lists accounts whose sign-in methods deserve a look, with an explanation of how to
read it and what to do: [Accounts that may be
affected](https://github.com/johnnycube/authkit/blob/v0.1.1/CHANGELOG.md#accounts-that-may-be-affected). Ordinary
accounts are in the list as well. Accounts that were never confirmed need no action.

## Rollouts and going back

Migrations only add columns, tables and indexes. What is no longer used is removed in a later release. Old and new
replicas can therefore run side by side, and you can go back to the release before. The schema stays new, and the older
code starts with it. authkit never undoes a migration.

Going back over several releases is not covered by this rule. Restore a backup in that case.

## Versions of Go and Postgres

authkit {{< version >}} needs Go 1.27 and Postgres 16 or newer. The tests run on Postgres 19.
