import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthkitError } from "../../src/errors.js";
import { createSessionStore, type SessionState } from "../../src/session.js";
import type { Account } from "../../src/types.js";
import * as fx from "../support/fixtures.js";

const account: Account = fx.account;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("session store", () => {
  it("follows the Svelte store contract", async () => {
    const store = createSessionStore({ load: () => Promise.resolve(account), autoRefresh: false });
    const seen: SessionState[] = [];
    const unsubscribe = store.subscribe((s) => seen.push(s));
    expect(seen).toEqual([{ status: "unknown", account: null }]);
    await store.refresh();
    expect(seen.at(-1)).toEqual({ status: "signed_in", account: fx.account });
    unsubscribe();
    store.clear();
    expect(seen).toHaveLength(2);
    expect(store.get().status).toBe("signed_out");
  });

  it("does not notify when clearing twice", () => {
    const store = createSessionStore({ load: () => Promise.resolve(account), autoRefresh: false });
    const run = vi.fn();
    store.subscribe(run);
    store.clear();
    store.clear();
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("treats 401 as signed out and rethrows other errors", async () => {
    const load = vi.fn().mockRejectedValueOnce(new AuthkitError("unauthorized", 401));
    const store = createSessionStore({ load, autoRefresh: false });
    expect(await store.refresh()).toEqual({ status: "signed_out", account: null });
    load.mockRejectedValueOnce(new AuthkitError("network_error", 0));
    await expect(store.refresh()).rejects.toMatchObject({ code: "network_error" });
    expect(store.get().status).toBe("signed_out");
  });

  it("shares concurrent refreshes", async () => {
    const load = vi.fn().mockResolvedValue(account);
    const store = createSessionStore({ load, autoRefresh: false });
    await Promise.all([store.refresh(), store.refresh()]);
    expect(load).toHaveBeenCalledOnce();
    await store.refresh();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("loads on the first subscription in a browser", async () => {
    vi.stubGlobal("window", {});
    const load = vi.fn().mockResolvedValue(account);
    const store = createSessionStore({ load });
    const states: string[] = [];
    store.subscribe((s) => states.push(s.status));
    store.subscribe(() => undefined);
    await vi.waitFor(() => expect(states).toEqual(["unknown", "signed_in"]));
    expect(load).toHaveBeenCalledOnce();
  });

  it("swallows a failed automatic load", async () => {
    vi.stubGlobal("window", {});
    const load = vi.fn().mockRejectedValue(new AuthkitError("network_error", 0));
    const store = createSessionStore({ load });
    store.subscribe(() => undefined);
    await vi.waitFor(() => expect(load).toHaveBeenCalled());
    expect(store.get().status).toBe("unknown");
  });

  it("does not load during server rendering", () => {
    const load = vi.fn().mockResolvedValue(account);
    createSessionStore({ load }).subscribe(() => undefined);
    expect(load).not.toHaveBeenCalled();
  });
});
