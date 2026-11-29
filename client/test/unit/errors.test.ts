import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AuthkitError, isAuthkitError, serverErrorCodes } from "../../src/errors.js";
import { routes } from "../../src/generated/routes.js";
import { operationIds } from "../support/contract.js";

const repo = fileURLToPath(new URL("../../../", import.meta.url));

describe("error codes", () => {
  it("know every code the Go handlers write", () => {
    const codes = new Set<string>();
    for (const f of readdirSync(repo).filter((n) => n.endsWith(".go") && !n.endsWith("_test.go"))) {
      const src = readFileSync(repo + f, "utf8");
      for (const m of src.matchAll(/writeError\(w, http\.Status\w+, "([a-z_]+)"\)|Error: "([a-z_]+)"/g)) {
        codes.add(m[1] ?? m[2] ?? "");
      }
    }
    expect(codes.size).toBeGreaterThan(20);
    expect([...codes].filter((c) => !(serverErrorCodes as readonly string[]).includes(c))).toEqual([]);
  });

  it("narrow with isAuthkitError and is()", () => {
    const e = new AuthkitError("reauth_required", 403, { retryAfter: 3 });
    expect(isAuthkitError(e)).toBe(true);
    expect(isAuthkitError(e, "reauth_required", "unauthorized")).toBe(true);
    expect(isAuthkitError(e, "unauthorized")).toBe(false);
    expect(isAuthkitError(new Error("x"))).toBe(false);
    expect(e.name).toBe("AuthkitError");
    expect(e.retryAfter).toBe(3);
  });
});

describe("generated routes", () => {
  it("cover every documented operation", () => {
    expect(Object.keys(routes).sort()).toEqual(operationIds().sort());
  });
});
