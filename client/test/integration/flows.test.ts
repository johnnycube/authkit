import { describe, expect, it } from "vitest";
import { AuthkitError, type WebAuthnAdapter } from "../../src/index.js";
import { advance, type Browser, browser, email, mailKind, mailToken, totpCode } from "./browser.js";

const password = "correct horse battery";

/** Registers and verifies an account, then signs in. */
async function signedIn(tag: string, b: Browser = browser()): Promise<{ b: Browser; addr: string }> {
  const addr = email(tag);
  await b.client.register({ email: addr, password, language: "de", altcha: await b.client.solveAltcha() });
  await b.client.verifyEmail({ token: await mailToken(addr, "verify_email"), password });
  expect((await b.client.login({ email: addr, password })).status).toBe("ok");
  return { b, addr };
}

const code = (e: unknown) => (e instanceof AuthkitError ? e.code : String(e));

describe("against the Go server", () => {
  it("registers, verifies, signs in and manages the account", async () => {
    const { b, addr } = await signedIn("reg");
    const s = b.client.session.get();
    expect(s.status).toBe("signed_in");
    expect(s.account?.email).toBe(addr);
    expect(s.account?.language).toBe("de");
    expect((await b.client.updateAccount({ language: "fr" })).language).toBe("fr");
    expect(b.client.session.get().account?.language).toBe("fr");

    const sessions = await b.client.listSessions();
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.current).toBe(true);

    await b.client.changePassword({ current_password: password, new_password: `${password}!` });
    await b.client.logout();
    expect(b.client.session.get().status).toBe("signed_out");
    expect((await b.client.login({ email: addr, password: `${password}!` })).status).toBe("ok");
    expect((await b.client.exportData()).account.email).toBe(addr);
    expect(b.violations).toEqual([]);
  });

  it("refuses unverified logins and wrong passwords, then asks for ALTCHA", async () => {
    const b = browser();
    const addr = email("fail");
    await b.client.register({ email: addr, password, altcha: await b.client.solveAltcha() });
    expect(code(await b.client.login({ email: addr, password }).catch((e: unknown) => e))).toBe("email_not_verified");
    let last: unknown;
    for (let i = 0; i < 3; i++) {
      last = await b.client.login({ email: addr, password: "wrong password" }).catch((e: unknown) => e);
    }
    expect(last).toMatchObject({ code: "invalid_credentials", status: 401, altchaRequired: true });
    // The client IP waits a second after the third failure; the account itself is never locked.
    expect(await b.client.login({ email: addr, password }).catch((e: unknown) => e)).toMatchObject({
      code: "rate_limited",
      status: 429,
    });
    await advance(1);
    expect(code(await b.client.login({ email: addr, password }).catch((e: unknown) => e))).toBe("altcha_required");
    await b.client.verifyEmail({ token: await mailToken(addr, "verify_email"), password });
    const r = await b.client.login({ email: addr, password, altcha: await b.client.solveAltcha() });
    expect(r.status).toBe("ok");
    expect(b.violations).toEqual([]);
  });

  it("keeps an address unverified until the password matches", async () => {
    const b = browser();
    const addr = email("foreign");
    await b.client.register({ email: addr, password, altcha: await b.client.solveAltcha() });
    const token = await mailToken(addr, "verify_email");
    expect(await b.client.verifyEmail({ token, password: "somebody else's" }).catch((e: unknown) => e)).toMatchObject({
      code: "password_mismatch",
      status: 401,
    });
    expect(code(await b.client.login({ email: addr, password }).catch((e: unknown) => e))).toBe("email_not_verified");
    await b.client.verifyEmail({ token, password });
    expect((await b.client.login({ email: addr, password })).status).toBe("ok");
    expect(b.violations).toEqual([]);
  });

  it("recovers a stale CSRF token", async () => {
    const { b } = await signedIn("csrf");
    await b.client.csrfToken();
    // A cleared cookie store invalidates the cached token (and the session).
    await b.jar.removeAllCookies();
    await b.client.logout();
    expect(b.client.session.get().status).toBe("signed_out");
  });

  it("enrols TOTP and uses it as second factor and for sudo mode", async () => {
    const { b, addr } = await signedIn("totp");
    const { secret } = await b.client.enrollTotp();
    const codes = await b.client.confirmTotp(await totpCode(secret));
    expect(codes).toHaveLength(10);
    expect(b.client.session.get().account?.totp_enabled).toBe(true);

    await b.client.logout();
    const first = await b.client.login({ email: addr, password });
    expect(first.status).toBe("mfa_required");
    expect(first.methods).toContain("totp");
    await advance(30);
    expect((await b.client.loginSecondFactor({ code: await totpCode(secret) })).status).toBe("ok");

    await b.client.logout();
    await b.client.login({ email: addr, password });
    expect((await b.client.loginSecondFactor({ recovery_code: codes[0] ?? "" })).status).toBe("ok");
    expect(b.client.session.get().account?.recovery_codes_left).toBe(9);

    // Outside the 5-minute window the server asks for re-authentication.
    await advance(6 * 60);
    let prompted = 0;
    const fresh = await b.client.withReauth(
      () => b.client.regenerateRecoveryCodes(),
      async () => {
        prompted++;
        await advance(30);
        return b.client.reauth({ code: await totpCode(secret) });
      },
    );
    expect(prompted).toBe(1);
    expect(fresh).toHaveLength(10);
    await b.client.disableTotp();
    expect(b.client.session.get().account?.totp_enabled).toBe(false);
    expect(b.violations).toEqual([]);
  });

  it("changes and reverts the email address", async () => {
    const { b, addr } = await signedIn("email");
    const next = email("next");
    await b.client.requestEmailChange(next);
    const token = await mailToken(next, "email_change_verify");
    // The link opened in another browser waits until the right account signs in there.
    const { b: other } = await signedIn("other");
    expect(code(await other.client.confirmEmailChange(token).catch((e: unknown) => e))).toBe("wrong_account");
    expect(other.client.session.get().status).toBe("signed_in");
    await other.client.logout();
    expect(code(await other.client.confirmEmailChange(token).catch((e: unknown) => e))).toBe("unauthorized");
    expect(other.client.session.get().status).toBe("signed_out");
    await other.client.login({ email: addr, password });
    await other.client.confirmEmailChange(token);
    expect(other.client.session.get().account?.email).toBe(next);
    await b.client.session.refresh();
    expect(b.client.session.get().account?.email).toBe(next);
    await b.client.revertEmailChange(await mailToken(addr, "email_change_notice"));
    expect(b.client.session.get().status).toBe("signed_out");
    expect(code(await b.client.getAccount().catch((e: unknown) => e))).toBe("unauthorized");
    expect(b.violations).toEqual([]);
  });

  it("resets the password", async () => {
    const { b, addr } = await signedIn("reset");
    const other = browser();
    await other.client.requestPasswordReset({ email: addr, altcha: await other.client.solveAltcha() });
    await other.client.confirmPasswordReset({
      token: await mailToken(addr, "password_reset"),
      password: "new password 1",
    });
    expect(code(await b.client.getAccount().catch((e: unknown) => e))).toBe("unauthorized");
    expect(b.client.session.get().status).toBe("signed_out");
    expect((await other.client.login({ email: addr, password: "new password 1" })).status).toBe("ok");
    await other.client.resendVerification({ email: addr, altcha: await other.client.solveAltcha() });
    expect(other.violations).toEqual([]);
  });

  it("schedules deletion, restores on login and cancels by mail", async () => {
    const { b, addr } = await signedIn("delete");
    const at = await b.client.requestDeletion();
    expect(Date.parse(at)).toBeGreaterThan(Date.now());
    expect(b.client.session.get().status).toBe("signed_out");
    const r = await b.client.login({ email: addr, password });
    expect(r.status).toBe("restore_required");
    expect((await b.client.restoreAccount()).status).toBe("ok");

    await b.client.requestDeletion();
    await b.client.cancelDeletion(await mailToken(addr, "deletion_scheduled"));
    expect((await b.client.login({ email: addr, password })).status).toBe("ok");
    expect(b.violations).toEqual([]);
  });

  it("manages sessions across browsers", async () => {
    const { b, addr } = await signedIn("sessions");
    const second = browser();
    await second.client.login({ email: addr, password });
    const other = (await b.client.listSessions()).find((s) => !s.current);
    expect(other).toBeDefined();
    await b.client.revokeSession(other?.id ?? "");
    expect(code(await second.client.getAccount().catch((e: unknown) => e))).toBe("unauthorized");
    await second.client.login({ email: addr, password });
    await b.client.logoutAll();
    expect(code(await second.client.getAccount().catch((e: unknown) => e))).toBe("unauthorized");
    expect(b.violations).toEqual([]);
  });

  it("serves passkey options the WebAuthn library accepts", async () => {
    const seen: unknown[] = [];
    const cancel = (opts: unknown) => {
      seen.push(opts);
      return Promise.reject(Object.assign(new Error("cancelled"), { name: "NotAllowedError" }));
    };
    const wa = { startRegistration: cancel, startAuthentication: cancel } as unknown as WebAuthnAdapter;
    const { b } = await signedIn("passkey", browser(wa));
    expect(code(await b.client.registerPasskey({ name: "x" }).catch((e: unknown) => e))).toBe("webauthn_cancelled");
    expect(code(await b.client.passkeyLogin().catch((e: unknown) => e))).toBe("webauthn_cancelled");
    expect(code(await b.client.reauthWithPasskey().catch((e: unknown) => e))).toBe("no_passkeys");
    expect(await b.client.listPasskeys()).toEqual([]);
    for (const o of seen) {
      expect(o).toMatchObject({ optionsJSON: { challenge: expect.any(String) } });
    }
    expect(seen).toHaveLength(2);
    expect(b.violations).toEqual([]);
  });

  it("lists no OAuth providers by default", async () => {
    const { b } = await signedIn("oauth");
    expect(await b.client.listOAuthProviders()).toEqual([]);
    expect(await b.client.listIdentities()).toEqual([]);
    expect(code(await b.client.startOAuth("github", { mode: "login" }).catch((e: unknown) => e))).toBe(
      "unknown_provider",
    );
    await mailKind(b.client.session.get().account?.email ?? "", "verify_email");
    expect(b.violations).toEqual([]);
  });
});
