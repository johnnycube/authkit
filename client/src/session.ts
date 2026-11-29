import { isAuthkitError } from "./errors.js";
import type { Account } from "./types.js";

export type SessionStatus = "unknown" | "signed_in" | "signed_out";

export interface SessionState {
  status: SessionStatus;
  /** The signed-in account; null unless status is signed_in. */
  account: Account | null;
}

export type Subscriber = (state: SessionState) => void;

/** Svelte-store compatible observable of the signed-in account. */
export interface SessionStore {
  /** Calls run now and on every change; returns the unsubscribe function. */
  subscribe(run: Subscriber): () => void;
  /** The current state. */
  get(): SessionState;
  /** Reloads the account from GET /account; 401 means signed out. Concurrent calls share one request. */
  refresh(): Promise<SessionState>;
  /** Marks the session as ended without a request. */
  clear(): void;
  /** Sets the signed-in account without a request, e.g. from a login response. */
  signIn(account: Account): void;
}

export interface SessionStoreOptions {
  load: () => Promise<Account>;
  /** Refresh on the first subscription in a browser; default true. */
  autoRefresh?: boolean | undefined;
}

const unknownState: SessionState = { status: "unknown", account: null };
const signedOut: SessionState = { status: "signed_out", account: null };

export function createSessionStore(opts: SessionStoreOptions): SessionStore {
  let state = unknownState;
  let pending: Promise<SessionState> | undefined;
  const subscribers = new Set<Subscriber>();
  const autoRefresh = opts.autoRefresh ?? true;

  const set = (next: SessionState) => {
    state = next;
    for (const run of [...subscribers]) {
      run(state);
    }
  };

  const refresh = (): Promise<SessionState> => {
    pending ??= opts
      .load()
      .then(
        (account): SessionState => ({ status: "signed_in", account }),
        (err: unknown): SessionState => {
          if (isAuthkitError(err) && err.status === 401) {
            return signedOut;
          }
          throw err;
        },
      )
      .then((next) => {
        set(next);
        return next;
      })
      .finally(() => {
        pending = undefined;
      });
    return pending;
  };

  return {
    subscribe(run) {
      subscribers.add(run);
      run(state);
      if (autoRefresh && subscribers.size === 1 && state.status === "unknown" && typeof window !== "undefined") {
        // Network errors leave the state unknown; the app can call refresh() again.
        refresh().catch(() => undefined);
      }
      return () => {
        subscribers.delete(run);
      };
    },
    get: () => state,
    refresh,
    signIn: (account) => {
      set({ status: "signed_in", account });
    },
    clear: () => {
      if (state.status !== "signed_out") {
        set(signedOut);
      }
    },
  };
}
