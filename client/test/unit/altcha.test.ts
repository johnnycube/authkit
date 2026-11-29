import { createChallenge, pbkdf2, verifySolution } from "altcha/lib";
import { describe, expect, it } from "vitest";
import { encodeAltchaPayload, solveAltcha } from "../../src/altcha.js";
import type { AltchaChallenge } from "../../src/types.js";

const { deriveKey } = pbkdf2;

const secret = "test-hmac-secret";

// Same shape as GET /auth/altcha: PBKDF2/SHA-256, signed, with a key signature and expiry.
async function challenge(): Promise<AltchaChallenge> {
  const c = await createChallenge({
    algorithm: "PBKDF2/SHA-256",
    deriveKey,
    cost: 10,
    keyLength: 32,
    counter: 20,
    expiresAt: new Date(Date.now() + 600_000),
    hmacSignatureSecret: secret,
    hmacKeySignatureSecret: `${secret}-key`,
  });
  return c as AltchaChallenge;
}

describe("altcha", () => {
  it("solves a protocol v2 challenge into a verifiable widget payload", async () => {
    const c = await challenge();
    const payload = await solveAltcha(c);
    const decoded = JSON.parse(atob(payload)) as { challenge: AltchaChallenge; solution: { counter: number } };
    expect(decoded.challenge).toEqual({ parameters: c.parameters, signature: c.signature });
    const res = await verifySolution({
      challenge: decoded.challenge,
      solution: decoded.solution as never,
      deriveKey,
      hmacSignatureSecret: secret,
      hmacKeySignatureSecret: `${secret}-key`,
    });
    expect(res.verified).toBe(true);
  });

  it("fails when aborted", async () => {
    const c = await challenge();
    c.parameters.keyPrefix = "ffffffffffffffff";
    const ctl = new AbortController();
    const p = solveAltcha(c, { signal: ctl.signal, timeout: 5_000 });
    ctl.abort();
    await expect(p).rejects.toMatchObject({ code: "altcha_failed" });
  });

  it("fails on an unsupported algorithm", async () => {
    const c = await challenge();
    c.parameters.algorithm = "NOPE";
    await expect(solveAltcha(c)).rejects.toMatchObject({ code: "altcha_failed" });
  });

  it("encodes base64 JSON", () => {
    const c = {
      parameters: { algorithm: "a", nonce: "n", salt: "s", cost: 1, keyLength: 1, keyPrefix: "p" },
      signature: "x",
    };
    expect(JSON.parse(atob(encodeAltchaPayload(c, { counter: 1, derivedKey: "k" })))).toEqual({
      challenge: c,
      solution: { counter: 1, derivedKey: "k" },
    });
  });
});
