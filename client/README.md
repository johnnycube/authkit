# @johnnycube/authkit-client

Framework-agnostic browser client for [authkit](https://github.com/johnnycube/authkit): a typed method per
endpoint, automatic CSRF handling, passkey ceremonies, ALTCHA solving and a session store that works in plain
JavaScript and as a Svelte store.

```sh
npm install https://github.com/johnnycube/authkit/releases/download/v0.1.0/johnnycube-authkit-client-0.1.0.tgz
```

```ts
import { createAuthClient } from "@johnnycube/authkit-client";

const auth = createAuthClient({ baseUrl: "https://api.example.com" });
```

The package is distributed as a signed tarball on each GitHub release, not through the npm registry. Its version
always equals the authkit Go module release it was built from, so a frontend pairs
`@johnnycube/authkit-client@X.Y.Z` with a backend on `github.com/johnnycube/authkit vX.Y.Z`. Documentation,
signature verification and a Renovate configuration are in the repository's
[README](https://github.com/johnnycube/authkit#typescript-client). MIT licensed.
