import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type AuthClient, AuthkitError, createAuthClient, type WebAuthnAdapter } from "../../src/index.js";
import { operationIds } from "../support/contract.js";
import * as fx from "../support/fixtures.js";
import { BASE, CSRF, err, type MockServer, mockServer } from "../support/mock-fetch.js";

const accepted = { status: 202, body: { status: "accepted" } };
const noContent = { status: 204 };
const loginOk = { status: 200, body: { status: "ok", user: fx.account } };
const reauthed = { status: 200, body: { reauthenticated_until: fx.now } };

// Every operation the client calls, answered with spec-valid payloads.
const happy = {
  getAccount: { status: 200, body: fx.account },
  getAltchaChallenge: { status: 200, body: fx.altchaChallenge },
  register: accepted,
  verifyEmail: noContent,
  resendVerification: accepted,
  login: loginOk,
  loginTotp: loginOk,
  loginPasskeyBegin: { status: 200, body: { options: fx.requestOptions } },
  loginPasskeyFinish: loginOk,
  loginRestore: loginOk,
  passkeyLoginBegin: { status: 200, body: { ceremony_id: "cer-1", options: fx.requestOptions } },
  passkeyLoginFinish: loginOk,
  logout: noContent,
  logoutAll: noContent,
  listSessions: { status: 200, body: { sessions: [fx.session] } },
  revokeSession: noContent,
  requestPasswordReset: accepted,
  confirmPasswordReset: noContent,
  changePassword: noContent,
  requestEmailChange: accepted,
  confirmEmailChange: noContent,
  revertEmailChange: noContent,
  listPasskeys: { status: 200, body: { passkeys: [fx.passkey] } },
  registerPasskeyBegin: { status: 200, body: { ceremony_id: "cer-2", options: fx.creationOptions } },
  registerPasskeyFinish: { status: 201, body: fx.passkey },
  renamePasskey: noContent,
  deletePasskey: noContent,
  enrollTotp: { status: 200, body: { secret: "JBSWY3DPEHPK3PXP", otpauth_url: "otpauth://totp/x" } },
  confirmTotp: { status: 200, body: { recovery_codes: fx.recoveryCodes } },
  disableTotp: noContent,
  regenerateRecoveryCodes: { status: 200, body: { recovery_codes: fx.recoveryCodes } },
  listOAuthProviders: { status: 200, body: { providers: [{ name: "github", display_name: "GitHub" }] } },
  startOAuth: { status: 200, body: { redirect_url: "https://github.com/login/oauth/authorize?x=1" } },
  listIdentities: { status: 200, body: { identities: [fx.identity] } },
  unlinkIdentity: noContent,
  reauthenticate: reauthed,
  reauthPasskeyBegin: { status: 200, body: { ceremony_id: "cer-3", options: fx.requestOptions } },
  reauthPasskeyFinish: reauthed,
  requestDeletion: { status: 202, body: { deletion_scheduled_for: fx.now } },
  cancelDeletion: noContent,
  exportData: {
    status: 200,
    body: { exported_at: fx.now, account: fx.user, totp_enabled: false, sessions: [], passkeys: [], identities: [] },
  },
  updateAccount: { status: 200, body: { ...fx.user, language: "de" } },
};

const allSeen = new Set<string>();
let srv: MockServer;
let wa: { startRegistration: ReturnType<typeof vi.fn>; startAuthentication: ReturnType<typeof vi.fn> };
let navigate: ReturnType<typeof vi.fn>;
let client: AuthClient;

beforeEach(() => {
  srv = mockServer(happy);
  wa = {
    startRegistration: vi.fn().mockResolvedValue(fx.registration),
    startAuthentication: vi.fn().mockResolvedValue(fx.assertion),
  };
  navigate = vi.fn();
  client = createAuthClient({
    baseUrl: `${BASE}/`,
    fetch: srv.fetch,
    webauthn: wa as unknown as WebAuthnAdapter,
    navigate: navigate as (url: string) => void,
  });
});

const last = (id: string) => srv.calls.filter((c) => c.operationId === id).at(-1);

afterEach(() => {
  for (const s of srv.seen) allSeen.add(s);
});

afterAll(() => {
  // Every documented operation except the provider redirect target (a browser navigation) is covered.
  const missing = operationIds().filter((id) => id !== "oauthCallback" && id !== "getCsrfToken" && !allSeen.has(id));
  expect(missing).toEqual([]);
});

describe("requests", () => {
  it("sends credentials and the CSRF token on unsafe requests only", async () => {
    await client.register({ email: "ada@example.com", password: "correct horse", altcha: "cGF5bG9hZA==" });
    await client.getAccount();
    const reg = last("register");
    expect(reg?.headers.get("X-CSRF-Token")).toBe(CSRF);
    expect(reg?.credentials).toBe("include");
    const acct = last("getAccount");
    expect(acct?.headers.get("X-CSRF-Token")).toBeNull();
    expect(acct?.credentials).toBe("include");
    expect(client.altchaChallengeUrl).toBe(`${BASE}/auth/altcha`);
  });
});

describe("registration and recovery", () => {
  it("covers the mail-link flows", async () => {
    await client.register({ email: "a@b.co", password: "0123456789", language: "de", altcha: "eA==" });
    expect(last("register")?.body).toEqual({ email: "a@b.co", password: "0123456789", language: "de", altcha: "eA==" });
    await client.verifyEmail({ token: fx.token, password: "0123456789" });
    expect(last("verifyEmail")?.body).toEqual({ token: fx.token, password: "0123456789" });
    await client.resendVerification({ email: "a@b.co", altcha: "eA==" });
    expect(last("resendVerification")?.body).toEqual({ email: "a@b.co", altcha: "eA==" });
    await client.requestPasswordReset({ email: "a@b.co", altcha: "eA==" });
    expect(last("requestPasswordReset")).toBeDefined();
    await client.confirmPasswordReset({ token: fx.token, password: "0123456789" });
    expect(client.session.get().status).toBe("signed_out");
    await client.confirmEmailChange(fx.token);
    expect(last("confirmEmailChange")?.body).toEqual({ token: fx.token });
    await client.revertEmailChange(fx.token);
    expect(client.session.get().status).toBe("signed_out");
    await client.cancelDeletion(fx.token);
    expect(last("cancelDeletion")?.body).toEqual({ token: fx.token });
  });

  it("loads the account after an email change", async () => {
    await client.confirmEmailChange(fx.token);
    expect(client.session.get().status).toBe("signed_in");
    const before = srv.calls.filter((c) => c.operationId === "getAccount").length;
    await client.confirmEmailChange(fx.token);
    expect(srv.calls.filter((c) => c.operationId === "getAccount").length).toBe(before + 1);
  });

  it("fetches the ALTCHA challenge", async () => {
    expect(await client.getAltchaChallenge()).toEqual(fx.altchaChallenge);
    last("getAltchaChallenge");
  });
});

describe("login", () => {
  it("signs in with a password and takes the account from the response", async () => {
    const r = await client.login({ email: "ada@example.com", password: "pw" });
    expect(r.status).toBe("ok");
    expect(client.session.get()).toEqual({ status: "signed_in", account: fx.account });
    expect(srv.calls.filter((c) => c.operationId === "getAccount")).toHaveLength(0);
  });

  it("loads the account when an ok response carries none", async () => {
    srv.on("login", { status: 200, body: { status: "ok" } });
    await client.login({ email: "ada@example.com", password: "pw" });
    expect(client.session.get()).toEqual({ status: "signed_in", account: fx.account });
  });

  it("keeps the store on mfa_required and finishes with TOTP or a recovery code", async () => {
    srv.on("login", { status: 200, body: { status: "mfa_required", methods: ["totp", "recovery_code"] } });
    const r = await client.login({ email: "ada@example.com", password: "pw", altcha: "eA==" });
    expect(r).toEqual({ status: "mfa_required", methods: ["totp", "recovery_code"] });
    expect(client.session.get().status).toBe("unknown");
    await client.loginSecondFactor({ code: "123456" });
    expect(last("loginTotp")?.body).toEqual({ code: "123456" });
    await client.loginSecondFactor({ recovery_code: "abcdef-ghjkmn" });
    expect(client.session.get().status).toBe("signed_in");
  });

  it("reports invalid credentials with the ALTCHA flag", async () => {
    srv.on("login", { status: 401, body: { error: "invalid_credentials", altcha_required: true } });
    const e = await client.login({ email: "a", password: "b" }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(AuthkitError);
    expect((e as AuthkitError).code).toBe("invalid_credentials");
    expect((e as AuthkitError).altchaRequired).toBe(true);
  });

  it("uses a passkey as second factor", async () => {
    const r = await client.loginWithPasskey();
    expect(r.status).toBe("ok");
    expect(wa.startAuthentication).toHaveBeenCalledWith({ optionsJSON: fx.requestOptions.publicKey });
    expect(last("loginPasskeyFinish")?.body).toEqual({ credential: fx.assertion });
  });

  it("logs in passwordless with a passkey, optionally through autofill", async () => {
    await client.passkeyLogin();
    expect(last("passkeyLoginFinish")?.body).toEqual({ ceremony_id: "cer-1", credential: fx.assertion });
    await client.passkeyLogin({ autofill: true });
    expect(wa.startAuthentication).toHaveBeenLastCalledWith({
      optionsJSON: fx.requestOptions.publicKey,
      useBrowserAutofill: true,
    });
  });

  it("omits a missing ceremony id", async () => {
    srv.on("passkeyLoginBegin", { status: 200, body: { options: fx.requestOptions } });
    srv.on("reauthPasskeyBegin", { status: 200, body: { options: fx.requestOptions } });
    srv.on("registerPasskeyBegin", { status: 200, body: { options: fx.creationOptions } });
    await client.passkeyLogin();
    expect(last("passkeyLoginFinish")?.body).toEqual({ credential: fx.assertion });
    await client.reauthWithPasskey();
    expect(last("reauthPasskeyFinish")?.body).toEqual({ credential: fx.assertion });
    await client.registerPasskey();
    expect(last("registerPasskeyFinish")?.body).toEqual({ credential: fx.registration });
  });

  it("restores an account waiting for deletion", async () => {
    srv.on("login", { status: 200, body: { status: "restore_required", deletion_scheduled_for: fx.now } });
    expect((await client.login({ email: "a", password: "b" })).status).toBe("restore_required");
    expect((await client.restoreAccount()).status).toBe("ok");
    expect(client.session.get().status).toBe("signed_in");
  });

  it("maps a cancelled ceremony", async () => {
    wa.startAuthentication.mockRejectedValueOnce(Object.assign(new Error("no"), { name: "NotAllowedError" }));
    await expect(client.passkeyLogin()).rejects.toMatchObject({ code: "webauthn_cancelled", status: 0 });
  });

  it("logs out", async () => {
    await client.login({ email: "a", password: "b" });
    await client.logout();
    expect(client.session.get().status).toBe("signed_out");
    await client.login({ email: "a", password: "b" });
    await client.logoutAll();
    expect(client.session.get().status).toBe("signed_out");
  });
});

describe("account", () => {
  it("reads and updates the account", async () => {
    expect(await client.getAccount()).toEqual(fx.account);
    const u = await client.updateAccount({ language: "de" });
    expect(u.language).toBe("de");
    expect(last("updateAccount")?.body).toEqual({ language: "de" });
  });

  it("manages sessions", async () => {
    expect(await client.listSessions()).toEqual([fx.session]);
    await client.revokeSession(fx.session.id);
    expect(last("revokeSession")?.params).toEqual({ id: fx.session.id });
  });

  it("changes password and email", async () => {
    await client.changePassword({ current_password: "old", new_password: "0123456789" });
    expect(last("changePassword")?.body).toEqual({ current_password: "old", new_password: "0123456789" });
    await client.requestEmailChange("new@example.com");
    expect(last("requestEmailChange")?.body).toEqual({ email: "new@example.com" });
  });

  it("manages passkeys", async () => {
    expect(await client.listPasskeys()).toEqual([fx.passkey]);
    expect(await client.registerPasskey({ name: "Laptop" })).toEqual(fx.passkey);
    expect(wa.startRegistration).toHaveBeenCalledWith({ optionsJSON: fx.creationOptions.publicKey });
    expect(last("registerPasskeyFinish")?.body).toEqual({
      ceremony_id: "cer-2",
      name: "Laptop",
      credential: fx.registration,
    });
    await client.renamePasskey(fx.passkey.id, "Phone");
    expect(last("renamePasskey")?.body).toEqual({ name: "Phone" });
    await client.deletePasskey(fx.passkey.id);
    expect(last("deletePasskey")?.params).toEqual({ id: fx.passkey.id });
  });

  it("enrols, confirms and disables TOTP", async () => {
    expect((await client.enrollTotp()).secret).toBe("JBSWY3DPEHPK3PXP");
    expect(await client.confirmTotp("123456")).toEqual(fx.recoveryCodes);
    expect(await client.regenerateRecoveryCodes()).toEqual(fx.recoveryCodes);
    await client.disableTotp();
    expect(last("disableTotp")).toBeDefined();
  });

  it("re-authenticates with password, code, recovery code and passkey", async () => {
    expect(await client.reauth({ password: "pw" })).toBe(fx.now);
    await client.reauth({ code: "123456" });
    await client.reauth({ recovery_code: "abcdef-ghjkmn" });
    expect(last("reauthenticate")?.body).toEqual({ recovery_code: "abcdef-ghjkmn" });
    expect(await client.reauthWithPasskey()).toBe(fx.now);
    expect(last("reauthPasskeyFinish")?.body).toEqual({ ceremony_id: "cer-3", credential: fx.assertion });
  });

  it("retries an action once after re-authentication", async () => {
    let n = 0;
    srv.on("disableTotp", () => (n++ === 0 ? err(403, "reauth_required") : { status: 204 }));
    const prompt = vi.fn(() => client.reauth({ password: "pw" }));
    await client.withReauth(() => client.disableTotp(), prompt);
    expect(prompt).toHaveBeenCalledOnce();
    expect(n).toBe(2);
    srv.on("disableTotp", err(409, "totp_disabled"));
    await expect(client.withReauth(() => client.disableTotp(), prompt)).rejects.toMatchObject({
      code: "totp_disabled",
    });
    expect(prompt).toHaveBeenCalledOnce();
  });

  it("checks the session before it reports it as ended", async () => {
    await client.session.refresh();
    srv.on("enrollTotp", err(401, "unauthorized"));
    await expect(client.enrollTotp()).rejects.toMatchObject({ code: "unauthorized" });
    expect(client.session.get().status).toBe("signed_in");

    const loads = () => srv.calls.filter((c) => c.operationId === "getAccount").length;
    const before = loads();
    srv.on("getAccount", err(401, "unauthorized"));
    await expect(client.enrollTotp()).rejects.toMatchObject({ code: "unauthorized" });
    expect(client.session.get().status).toBe("signed_out");
    expect(loads()).toBe(before + 1);

    srv.on("getAccount", { status: 200, body: fx.account });
    await client.session.refresh();
    // No answer about the session is no reason to end it.
    const offline = () => {
      throw new TypeError("Failed to fetch");
    };
    for (const answer of [err(500, "internal"), err(429, "rate_limited"), offline]) {
      srv.on("getAccount", answer);
      await expect(client.enrollTotp()).rejects.toMatchObject({ code: "unauthorized" });
      expect(client.session.get().status).toBe("signed_in");
    }
  });

  it("schedules deletion, exports data", async () => {
    await client.session.refresh();
    expect(await client.requestDeletion()).toBe(fx.now);
    expect(client.session.get().status).toBe("signed_out");
    expect((await client.exportData()).totp_enabled).toBe(false);
  });
});

describe("oauth", () => {
  it("lists providers and identities and unlinks", async () => {
    expect(await client.listOAuthProviders()).toEqual([{ name: "github", display_name: "GitHub" }]);
    expect(await client.listIdentities()).toEqual([fx.identity]);
    await client.unlinkIdentity(fx.identity.id);
    expect(last("unlinkIdentity")?.params).toEqual({ id: fx.identity.id });
  });

  it("starts flows in every mode", async () => {
    expect(await client.startOAuth("github", { mode: "login", language: "de" })).toContain("github.com");
    expect(last("startOAuth")).toMatchObject({
      params: { provider: "github" },
      body: { mode: "login", language: "de" },
    });
    await client.redirectToOAuth("github", { mode: "login" });
    expect(navigate).toHaveBeenCalledWith("https://github.com/login/oauth/authorize?x=1");
    await client.linkIdentity("github");
    expect(last("startOAuth")?.body).toEqual({ mode: "link" });
    await client.reauthWithOAuth("github", "fr");
    expect(last("startOAuth")?.body).toEqual({ mode: "reauth", language: "fr" });
  });

  it("navigates with window.location by default", async () => {
    const assign = vi.fn();
    vi.stubGlobal("window", { location: { assign } });
    try {
      const c = createAuthClient({ baseUrl: BASE, fetch: srv.fetch, autoRefresh: false });
      await c.redirectToOAuth("github", { mode: "login" });
      expect(assign).toHaveBeenCalledWith("https://github.com/login/oauth/authorize?x=1");
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("altcha", () => {
  it("fetches and solves a challenge", async () => {
    vi.doMock("../../src/altcha.js", () => ({ solveAltcha: vi.fn().mockResolvedValue("cGF5bG9hZA==") }));
    try {
      expect(await client.solveAltcha({ timeout: 1000 })).toBe("cGF5bG9hZA==");
      expect(last("getAltchaChallenge")).toBeDefined();
    } finally {
      vi.doUnmock("../../src/altcha.js");
    }
  });
});

describe("own API calls", () => {
  it("exposes the CSRF token and an authenticated fetch", async () => {
    expect(await client.csrfToken()).toBe(CSRF);
    const res = await client.fetch(`${BASE}/auth/logout`, { method: "POST" });
    expect(res.status).toBe(204);
    expect(last("logout")?.headers.get("X-CSRF-Token")).toBe(CSRF);
  });
});
