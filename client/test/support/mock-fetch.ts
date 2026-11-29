// A fake authkit server for unit tests: every request and response is checked against api/openapi.yaml.
import { type MatchedOperation, matchOperation, validateRequest, validateResponse } from "./contract.js";

export const BASE = "https://api.example.test";
export const CSRF = "csrf-token-1";

export interface MockRequest {
  operationId: string;
  method: string;
  path: string;
  params: Record<string, string>;
  headers: Headers;
  body: unknown;
  credentials: RequestCredentials | undefined;
}

export interface MockResponse {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
  /** Skip the contract check, for deliberately broken answers. */
  raw?: string;
}

export type Handler = (req: MockRequest) => MockResponse | Promise<MockResponse>;

export interface MockServer {
  fetch: typeof fetch;
  calls: MockRequest[];
  on(operationId: string, handler: Handler | MockResponse): void;
  /** Operation ids seen so far. */
  seen: Set<string>;
}

export function mockServer(handlers: Record<string, Handler | MockResponse> = {}): MockServer {
  const table = new Map<string, Handler>();
  const on = (id: string, h: Handler | MockResponse) => {
    table.set(id, typeof h === "function" ? h : () => h);
  };
  for (const [id, h] of Object.entries(handlers)) on(id, h);
  if (!table.has("getCsrfToken")) on("getCsrfToken", { status: 200, body: { csrf_token: CSRF } });

  const calls: MockRequest[] = [];
  const seen = new Set<string>();

  const fetchImpl = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.origin !== BASE) throw new Error(`mock: unexpected origin ${url.origin}`);
    const method = (init.method ?? "GET").toUpperCase();
    const m: MatchedOperation | undefined = matchOperation(method, url.pathname);
    if (!m) throw new Error(`mock: undocumented ${method} ${url.pathname}`);
    const headers = new Headers(init.headers);
    const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
    validateRequest(m, body);
    if (method !== "GET" && !headers.get("X-CSRF-Token")) throw new Error(`mock: ${m.operationId} without CSRF token`);
    if (body !== undefined && headers.get("Content-Type") !== "application/json") {
      throw new Error(`mock: ${m.operationId} body without JSON content type`);
    }
    const req: MockRequest = {
      operationId: m.operationId,
      method,
      path: url.pathname,
      params: m.params,
      headers,
      body,
      credentials: init.credentials,
    };
    calls.push(req);
    seen.add(m.operationId);
    const h = table.get(m.operationId);
    if (!h) throw new Error(`mock: no handler for ${m.operationId}`);
    const r = await h(req);
    if (r.raw !== undefined) {
      return new Response(r.raw, { status: r.status, headers: r.headers ?? {} });
    }
    validateResponse(m, r.status, r.body);
    const resHeaders = { ...(r.body !== undefined ? { "Content-Type": "application/json" } : {}), ...r.headers };
    return new Response(r.body === undefined ? null : JSON.stringify(r.body), {
      status: r.status,
      headers: resHeaders,
    });
  };

  return { fetch: fetchImpl as typeof fetch, calls, on, seen };
}

export const err = (status: number, error: string, headers?: Record<string, string>): MockResponse =>
  headers ? { status, body: { error }, headers } : { status, body: { error } };
