import { describe, expect, it, vi } from "vitest";
import { AuthkitError } from "../../src/errors.js";
import { Transport } from "../../src/transport.js";
import * as fx from "../support/fixtures.js";
import { BASE, CSRF, err, mockServer } from "../support/mock-fetch.js";

describe("CSRF", () => {
  it("fetches the token once for concurrent requests", async () => {
    const srv = mockServer({ logout: { status: 204 } });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await Promise.all([t.call("logout"), t.call("logout"), t.call("logout")]);
    expect(srv.calls.filter((c) => c.operationId === "getCsrfToken")).toHaveLength(1);
    await t.call("logout");
    expect(srv.calls.filter((c) => c.operationId === "getCsrfToken")).toHaveLength(1);
  });

  it("refetches the token and retries once on csrf_failed", async () => {
    let n = 0;
    const srv = mockServer({
      getCsrfToken: () => ({ status: 200, body: { csrf_token: `tok-${++n}` } }),
      logout: (req) => (req.headers.get("X-CSRF-Token") === "tok-2" ? { status: 204 } : err(403, "csrf_failed")),
    });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await t.call("logout");
    expect(srv.calls.map((c) => c.operationId)).toEqual(["getCsrfToken", "logout", "getCsrfToken", "logout"]);
  });

  it("gives up after one retry", async () => {
    const srv = mockServer({ logout: err(403, "csrf_failed") });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await expect(t.call("logout")).rejects.toMatchObject({ code: "csrf_failed", status: 403 });
    expect(srv.calls.filter((c) => c.operationId === "logout")).toHaveLength(2);
  });

  it("does not retry other 403 answers", async () => {
    const srv = mockServer({ disableTotp: err(403, "reauth_required") });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await expect(t.call("disableTotp")).rejects.toMatchObject({ code: "reauth_required" });
    expect(srv.calls.filter((c) => c.operationId === "disableTotp")).toHaveLength(1);
  });

  it("forces a new token", async () => {
    let n = 0;
    const srv = mockServer({ getCsrfToken: () => ({ status: 200, body: { csrf_token: `tok-${++n}` } }) });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    expect(await t.csrfToken()).toBe("tok-1");
    expect(await t.csrfToken(true)).toBe("tok-2");
  });
});

describe("errors", () => {
  it("maps rate limits with Retry-After", async () => {
    const srv = mockServer({ register: err(429, "rate_limited", { "Retry-After": "42" }) });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    const e = (await t
      .call("register", { body: { email: "a@b.co", password: "0123456789", altcha: "eA==" } })
      .catch((x: unknown) => x)) as AuthkitError;
    expect(e).toBeInstanceOf(AuthkitError);
    expect(e.is("rate_limited")).toBe(true);
    expect(e.retryAfter).toBe(42);
    expect(e.altchaRequired).toBe(false);
    expect(e.message).toBe("authkit: rate_limited (HTTP 429)");
  });

  it("maps non-JSON errors to unexpected_response", async () => {
    const srv = mockServer({ getAccount: { status: 502, raw: "<html>bad gateway</html>" } });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await expect(t.call("getAccount")).rejects.toMatchObject({ code: "unexpected_response", status: 502 });
  });

  it("rejects a success without JSON", async () => {
    const srv = mockServer({ getAccount: { status: 200, raw: "" } });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await expect(t.call("getAccount")).rejects.toMatchObject({ code: "unexpected_response", status: 200 });
  });

  it("wraps network failures", async () => {
    const boom = new TypeError("Failed to fetch");
    const t = new Transport({ baseUrl: BASE, fetch: vi.fn().mockRejectedValue(boom) });
    const e = (await t.call("getAccount").catch((x: unknown) => x)) as AuthkitError;
    expect(e.code).toBe("network_error");
    expect(e.status).toBe(0);
    expect(e.cause).toBe(boom);
    expect(e.message).toBe("authkit: network_error");
  });

  it("reports a lost session where one is needed", async () => {
    const onUnauthorized = vi.fn();
    const srv = mockServer({
      getAccount: err(401, "unauthorized"),
      loginRestore: err(401, "pending_expired"),
      reauthenticate: err(401, "invalid_credentials"),
    });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch, onUnauthorized });
    await expect(t.call("loginRestore")).rejects.toMatchObject({ code: "pending_expired" });
    await expect(t.call("reauthenticate", { body: { password: "x" } })).rejects.toMatchObject({
      code: "invalid_credentials",
    });
    expect(onUnauthorized).not.toHaveBeenCalled();
    await expect(t.call("getAccount")).rejects.toMatchObject({ code: "unauthorized" });
    expect(onUnauthorized).toHaveBeenCalledOnce();
    srv.on("confirmEmailChange", err(401, "unauthorized"));
    await expect(t.call("confirmEmailChange", { body: { token: "A".repeat(43) } })).rejects.toMatchObject({
      code: "unauthorized",
    });
    expect(onUnauthorized).toHaveBeenLastCalledWith("/auth/email/confirm");
    srv.on("confirmEmailChange", err(403, "wrong_account"));
    await expect(t.call("confirmEmailChange", { body: { token: "A".repeat(43) } })).rejects.toMatchObject({
      code: "wrong_account",
    });
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
  });
});

describe("paths", () => {
  it("encodes path parameters", async () => {
    const srv = mockServer({ startOAuth: { status: 200, body: { redirect_url: "https://p.example/a" } } });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    await t.call("startOAuth", { params: { provider: "a b" }, body: { mode: "login" } });
    expect(srv.calls.at(-1)?.path).toBe("/auth/oauth/a%20b/start");
  });

  it("refuses a missing path parameter", async () => {
    const t = new Transport({ baseUrl: BASE, fetch: mockServer().fetch });
    await expect(t.call("revokeSession")).rejects.toThrow(TypeError);
  });

  it("strips trailing slashes and uses globalThis.fetch by default", async () => {
    const srv = mockServer({ getAccount: { status: 200, body: fx.account } });
    vi.stubGlobal("fetch", srv.fetch);
    try {
      const t = new Transport({ baseUrl: `${BASE}///` });
      expect(t.url("/x")).toBe(`${BASE}/x`);
      expect(await t.call("getAccount")).toEqual(fx.account);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("fetch", () => {
  it("adds credentials and the CSRF token to unsafe requests and retries on csrf_failed", async () => {
    let n = 0;
    const srv = mockServer({
      getCsrfToken: () => ({ status: 200, body: { csrf_token: `tok-${++n}` } }),
      logout: (req) => (req.headers.get("X-CSRF-Token") === "tok-2" ? { status: 204 } : err(403, "csrf_failed")),
      getAccount: { status: 200, body: fx.account },
    });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    const res = await t.fetch(`${BASE}/auth/logout`, { method: "post", headers: { "X-Custom": "1" } });
    expect(res.status).toBe(204);
    expect(srv.calls.at(-1)?.headers.get("X-Custom")).toBe("1");
    const get = await t.fetch(new Request(`${BASE}/account`));
    expect(get.status).toBe(200);
    expect(srv.calls.at(-1)?.headers.get("X-CSRF-Token")).toBeNull();
    expect(srv.calls.at(-1)?.credentials).toBe("include");
  });

  it("passes other answers through", async () => {
    const srv = mockServer({ logout: err(403, "origin_forbidden") });
    const t = new Transport({ baseUrl: BASE, fetch: srv.fetch });
    const res = await t.fetch(`${BASE}/auth/logout`, { method: "POST" });
    expect(res.status).toBe(403);
    expect(srv.calls.filter((c) => c.operationId === "logout")).toHaveLength(1);
    expect(CSRF).toBeTruthy();
  });

  it("never sends the CSRF token to another origin", async () => {
    const seen: Request[] = [];
    const t = new Transport({
      baseUrl: BASE,
      fetch: async (input, init) => {
        seen.push(new Request(input, init));
        return new Response(null, { status: 204 });
      },
    });
    await t.fetch("https://third-party.example/hook", { method: "POST" });
    await t.fetch(new Request("https://api.example.test.evil.example/x", { method: "DELETE" }));
    expect(seen).toHaveLength(2);
    for (const r of seen) {
      expect(r.headers.get("X-CSRF-Token")).toBeNull();
    }
  });

  it("resolves relative URLs against the page", async () => {
    const headers: (string | null)[] = [];
    const record = async (_input: RequestInfo | URL, init?: RequestInit) => {
      headers.push(new Headers(init?.headers).get("X-CSRF-Token"));
      return new Response(JSON.stringify({ csrf_token: CSRF }), { status: 200 });
    };
    vi.stubGlobal("location", { href: `${BASE}/app/page` });
    try {
      await new Transport({ baseUrl: BASE, fetch: record }).fetch("/auth/logout", { method: "POST" });
    } finally {
      vi.unstubAllGlobals();
    }
    await new Transport({ baseUrl: "::bad", fetch: record }).fetch("/x", { method: "POST" });
    expect(headers.filter((h) => h !== null)).toEqual([CSRF]);
  });
});
