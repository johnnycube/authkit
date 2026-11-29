import { describe, expect, it, vi } from "vitest";

vi.mock("@simplewebauthn/browser", () => ({
  startRegistration: vi.fn().mockResolvedValue({ id: "reg" }),
  startAuthentication: vi.fn().mockResolvedValue({ id: "auth" }),
}));

const sw = await import("@simplewebauthn/browser");
const { browserWebAuthn, ceremony, publicKeyOptions } = await import("../../src/webauthn.js");
const { AuthkitError } = await import("../../src/errors.js");
const { createAuthClient } = await import("../../src/index.js");
const fx = await import("../support/fixtures.js");
const { BASE, mockServer } = await import("../support/mock-fetch.js");

describe("webauthn", () => {
  it("delegates to @simplewebauthn/browser by default", async () => {
    const srv = mockServer({
      passkeyLoginBegin: { status: 200, body: { ceremony_id: "c", options: fx.requestOptions } },
      passkeyLoginFinish: { status: 200, body: { status: "mfa_required", methods: ["totp"] } },
    });
    const client = createAuthClient({ baseUrl: BASE, fetch: srv.fetch, autoRefresh: false });
    await client.passkeyLogin();
    expect(sw.startAuthentication).toHaveBeenCalledWith({ optionsJSON: fx.requestOptions.publicKey });
    expect(browserWebAuthn.startRegistration).toBe(sw.startRegistration);
  });

  it("requires options.publicKey", () => {
    expect(publicKeyOptions({ publicKey: { challenge: "x" } })).toEqual({ challenge: "x" });
    expect(() => publicKeyOptions({})).toThrow(AuthkitError);
    expect(() => publicKeyOptions({ publicKey: null })).toThrow(AuthkitError);
  });

  it.each([
    [Object.assign(new Error("x"), { name: "NotAllowedError" }), "webauthn_cancelled"],
    [Object.assign(new Error("x"), { name: "AbortError" }), "webauthn_cancelled"],
    [Object.assign(new Error("x"), { code: "ERROR_CEREMONY_ABORTED" }), "webauthn_cancelled"],
    [Object.assign(new Error("x"), { name: "InvalidStateError" }), "webauthn_failed"],
    ["not an error", "webauthn_failed"],
    [null, "webauthn_failed"],
  ])("maps %o to %s", async (cause, code) => {
    const e = (await ceremony(() => Promise.reject(cause)).catch((x: unknown) => x)) as InstanceType<
      typeof AuthkitError
    >;
    expect(e.code).toBe(code);
    expect(e.cause).toBe(cause);
  });

  it("passes AuthkitErrors through", async () => {
    const inner = new AuthkitError("unexpected_response", 0);
    await expect(ceremony(() => Promise.reject(inner))).rejects.toBe(inner);
  });
});
