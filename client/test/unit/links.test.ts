import { afterEach, describe, expect, it, vi } from "vitest";
import { clearLinkToken, readLinkToken, readOAuthResult } from "../../src/links.js";
import { token } from "../support/fixtures.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("mail links", () => {
  it("reads the fragment token", () => {
    expect(readLinkToken({ hash: `#token=${token}` })).toBe(token);
    expect(readLinkToken({ hash: `#lang=de&token=${token}` })).toBe(token);
    expect(readLinkToken({ hash: "" })).toBeNull();
    expect(readLinkToken({ hash: "#token=short" })).toBeNull();
  });

  it("uses window.location in the browser and refuses outside", () => {
    expect(() => readLinkToken()).toThrow(TypeError);
    vi.stubGlobal("window", { location: { hash: `#token=${token}`, search: "?status=ok" } });
    expect(readLinkToken()).toBe(token);
    expect(readOAuthResult()).toEqual({ ok: true, status: "ok" });
  });

  it("clears the fragment from history", () => {
    clearLinkToken();
    const replaceState = vi.fn();
    vi.stubGlobal("window", {
      location: { hash: `#token=${token}`, pathname: "/verify", search: "?x=1" },
      history: { state: { a: 1 }, replaceState },
    });
    clearLinkToken();
    expect(replaceState).toHaveBeenCalledWith({ a: 1 }, "", "/verify?x=1");
    vi.stubGlobal("window", { location: { hash: "" }, history: { replaceState } });
    clearLinkToken();
    expect(replaceState).toHaveBeenCalledOnce();
  });
});

describe("oauth result", () => {
  it.each([
    ["?status=linked", { ok: true, status: "linked" }],
    ["?status=mfa_required", { ok: true, status: "mfa_required" }],
    ["?error=account_exists", { ok: false, error: "account_exists" }],
    ["?status=bogus", { ok: false, error: "provider_error" }],
    ["", null],
  ])("reads %s", (search, want) => {
    expect(readOAuthResult({ hash: "", search })).toEqual(want);
  });

  it("handles a location without search", () => {
    expect(readOAuthResult({ hash: "" })).toBeNull();
  });
});
