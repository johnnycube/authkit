// Fails when src/generated drifted from api/openapi.yaml.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "authkit-gen-"));
const bin = (name) => join("node_modules", ".bin", name);
try {
  execFileSync(bin("openapi-typescript"), ["../api/openapi.yaml", "-o", join(dir, "openapi.ts")], { stdio: "pipe" });
  execFileSync("node", ["scripts/gen-routes.mjs", "../api/openapi.yaml", join(dir, "routes.ts")]);
  execFileSync(bin("biome"), ["format", "--write", dir], { stdio: "pipe" });
  let drift = false;
  for (const f of ["openapi.ts", "routes.ts"]) {
    if (readFileSync(join(dir, f), "utf8") !== readFileSync(join("src/generated", f), "utf8")) {
      console.error(`src/generated/${f} is out of date: run \`npm run gen\``);
      drift = true;
    }
  }
  process.exit(drift ? 1 : 0);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
