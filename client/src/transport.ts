import { AuthkitError } from "./errors.js";
import { routes } from "./generated/routes.js";
import type { OperationId, RequestBody, Success } from "./types.js";

export interface CallInput<K extends OperationId> {
  params?: Record<string, string>;
  body?: RequestBody<K>;
}

export interface TransportOptions {
  baseUrl: string;
  fetch?: typeof fetch | undefined;
  /** Called with the path when an endpoint that needs a session answers 401 unauthorized; the call fails once it is done. */
  onUnauthorized?: ((path: string) => unknown) | undefined;
}

const csrfHeader = "X-CSRF-Token";
const safeMethods = new Set(["GET", "HEAD", "OPTIONS"]);

/** Sends authkit requests with credentials and the CSRF token, and maps errors to AuthkitError. */
export class Transport {
  readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly onUnauthorized: ((path: string) => unknown) | undefined;
  private csrf: string | undefined;
  private csrfPending: Promise<string> | undefined;

  constructor(opts: TransportOptions) {
    let base = opts.baseUrl;
    while (base.endsWith("/")) base = base.slice(0, -1); // a loop, not /\/+$/: no backtracking on long inputs
    this.baseUrl = base;
    // Bound so window.fetch keeps its receiver.
    this.fetchImpl = opts.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.onUnauthorized = opts.onUnauthorized;
  }

  url(path: string): string {
    return this.baseUrl + path;
  }

  /** The CSRF token, fetched once and shared by concurrent callers; force refetches it. */
  csrfToken(force = false): Promise<string> {
    if (force) {
      this.csrf = undefined;
    }
    if (this.csrf !== undefined) {
      return Promise.resolve(this.csrf);
    }
    this.csrfPending ??= this.call("getCsrfToken", {})
      .then((r) => {
        this.csrf = r.csrf_token;
        return r.csrf_token;
      })
      .finally(() => {
        this.csrfPending = undefined;
      });
    return this.csrfPending;
  }

  /** fetch with credentials, plus the CSRF header and one csrf_failed retry on unsafe requests to the API origin. */
  async fetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
    const method = (init.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const unsafe = !safeMethods.has(method) && this.isApiOrigin(input);
    const run = async (force: boolean) => {
      const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
      if (unsafe) {
        headers.set(csrfHeader, await this.csrfToken(force));
      }
      return this.fetchImpl(input, { ...init, headers, credentials: "include" });
    };
    const res = await run(false);
    if (unsafe && res.status === 403 && errorCode(await readJSON(res.clone())) === "csrf_failed") {
      return run(true);
    }
    return res;
  }

  // The CSRF token never leaves for another origin.
  private isApiOrigin(input: RequestInfo | URL): boolean {
    const raw = input instanceof Request ? input.url : String(input);
    try {
      const page = globalThis.location?.href;
      const api = new URL(this.baseUrl, page);
      return new URL(raw, page ?? api).origin === api.origin;
    } catch {
      return false;
    }
  }

  async call<K extends OperationId>(op: K, input: CallInput<K> = {}): Promise<Success<K>> {
    const route = routes[op];
    const path = route.path.replace(/\{(\w+)\}/g, (_, name: string) => {
      const v = input.params?.[name];
      if (v === undefined) {
        throw new TypeError(`authkit: missing path parameter ${name}`);
      }
      return encodeURIComponent(v);
    });
    let res = await this.send(route.method, path, route.csrf, input.body);
    if (route.csrf && res.status === 403) {
      const body = await readJSON(res.clone());
      if (errorCode(body) === "csrf_failed") {
        await this.csrfToken(true);
        res = await this.send(route.method, path, true, input.body);
      }
    }
    return this.parse(res, path) as Promise<Success<K>>;
  }

  private async send(method: string, path: string, csrf: boolean, body: unknown): Promise<Response> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (csrf) {
      headers[csrfHeader] = await this.csrfToken();
    }
    const init: RequestInit = { method, headers, credentials: "include" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    try {
      return await this.fetchImpl(this.url(path), init);
    } catch (cause) {
      throw new AuthkitError("network_error", 0, { cause });
    }
  }

  private async parse(res: Response, path: string): Promise<unknown> {
    if (res.ok) {
      if (res.status === 204) {
        return undefined;
      }
      const body = await readJSON(res);
      if (body === undefined) {
        throw new AuthkitError("unexpected_response", res.status);
      }
      return body;
    }
    const body = await readJSON(res);
    const code = errorCode(body) ?? "unexpected_response";
    const retry = Number.parseInt(res.headers.get("Retry-After") ?? "", 10);
    const err = new AuthkitError(code, res.status, {
      retryAfter: Number.isFinite(retry) ? retry : undefined,
      altchaRequired: isRecord(body) && body["altcha_required"] === true,
    });
    if (res.status === 401 && code === "unauthorized" && needsSession(path)) {
      await this.onUnauthorized?.(path);
    }
    throw err;
  }
}

// Confirming an email change is the one mail link that needs a session.
function needsSession(path: string): boolean {
  return path.startsWith("/account") || path === routes.confirmEmailChange.path;
}

async function readJSON(res: Response): Promise<unknown> {
  try {
    return (await res.json()) as unknown;
  } catch {
    return undefined;
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null;
}

function errorCode(body: unknown): string | undefined {
  return isRecord(body) && typeof body["error"] === "string" ? body["error"] : undefined;
}
