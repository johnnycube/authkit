// Keeps the package and api/openapi.yaml in lockstep with the Go module: one version (the release tag) and the
// repository's licence.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parse } from "yaml";

const fail = (msg) => {
  console.error(`release-check: ${msg}`);
  process.exitCode = 1;
};

const { version } = JSON.parse(readFileSync("package.json", "utf8"));
const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
if (lock.version !== version || lock.packages?.[""]?.version !== version) {
  fail(`package-lock.json version differs from package.json ${version}: run \`make version V=v${version}\``);
}

// Newest released section of the shared CHANGELOG; 0.0.0 until the first release.
const released = readFileSync("../CHANGELOG.md", "utf8").match(/^## \[(\d+\.\d+\.\d+[^\]]*)\]/m)?.[1] ?? "0.0.0";
if (version !== released) {
  fail(
    `package.json version ${version} differs from the newest CHANGELOG.md release ${released}: run \`make version V=v${released}\``,
  );
}

const api = parse(readFileSync("../api/openapi.yaml", "utf8")).info?.version;
if (api !== version) {
  fail(`api/openapi.yaml info.version ${api} differs from package.json ${version}: run \`make version V=v${version}\``);
}

// On a tagged commit the tag wins.
let tag = "";
try {
  tag = execFileSync("git", ["describe", "--tags", "--exact-match", "--match", "v*"], {
    stdio: ["ignore", "pipe", "ignore"],
  })
    .toString()
    .trim();
} catch {
  // not a tagged commit, or no git
}
if (tag && tag !== `v${version}`) {
  fail(`HEAD is tagged ${tag} but package.json says ${version}`);
}

if (readFileSync("LICENSE", "utf8") !== readFileSync("../LICENSE", "utf8")) {
  fail("client/LICENSE differs from ../LICENSE: copy it");
}
