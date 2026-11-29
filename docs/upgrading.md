# Upgrading

authkit follows [Semantic Versioning](https://semver.org/) with the pre-1.0 rules of
[ADR 0008](adr/0008-public-surface-and-stability.md): before v1, a minor version (0.x.0) may break the public
surface, a patch version (0.x.y) does not. Every breaking change is listed in [CHANGELOG.md](../CHANGELOG.md).

## Steps

1. Read the CHANGELOG sections between your version and the target. Note the `Migrations:` line of each release.
2. Move the Go module and the TypeScript client together, they share one version:

   ```sh
   go get github.com/johnnycube/authkit@vX.Y.Z
   npm install https://github.com/johnnycube/authkit/releases/download/vX.Y.Z/johnnycube-authkit-client-X.Y.Z.tgz
   ```

3. Deploy. `authkit.Migrate` applies new migrations on start under a Postgres session lock, so concurrent
   replicas migrate once.

## Migrations and rollbacks

Migrations are expand/contract ([ADR 0005](adr/0005-schema-ownership.md)): a release only adds columns, tables
and indexes; drops and renames follow in a later release after the code stopped using them. A rolling update and
a rollback to the previous release therefore keep working: the previous binary starts against the newer schema.
authkit never migrates down in production. A migration that would break host foreign keys (changing
`users.id`) needs a major version.

## Automating updates

Renovate picks up the Go module through its `gomod` manager. The client tarball URL needs a custom manager; see
[Keeping the client current](../README.md#keeping-the-client-current) in the README.
