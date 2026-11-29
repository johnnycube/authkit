// A cookie-keeping "browser" for the integration tests; every authkit answer is checked against api/openapi.yaml.
import makeFetchCookie from "fetch-cookie";
import { CookieJar } from "tough-cookie";
import { inject } from "vitest";
import { type AuthClient, createAuthClient, type WebAuthnAdapter } from "../../src/index.js";
import { matchOperation, validateResponse } from "../support/contract.js";

export const origin = "http://localhost:4321";

export interface Browser {
  client: AuthClient;
  jar: CookieJar;
  /** Responses that did not match the spec. */
  violations: string[];
}

const rnd = () => Math.floor(Math.random() * 256);

export function baseUrl(): string {
  return inject("baseUrl");
}

export function browser(webauthn?: WebAuthnAdapter): Browser {
  const jar = new CookieJar();
  const cookieFetch = makeFetchCookie(fetch, jar);
  const violations: string[] = [];
  const base = baseUrl();
  const ip = `10.${rnd()}.${rnd()}.${rnd()}`;
  const checked: typeof fetch = async (input, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", origin);
    headers.set("X-Forwarded-For", ip);
    const res = await cookieFetch(input, { ...init, headers });
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    const m = matchOperation(init.method ?? "GET", url.pathname);
    if (m) {
      const text = await res.clone().text();
      try {
        validateResponse(m, res.status, text === "" ? undefined : JSON.parse(text));
      } catch (e) {
        violations.push((e as Error).message);
      }
    }
    return res;
  };
  const client = createAuthClient({ baseUrl: base, fetch: checked, autoRefresh: false, webauthn });
  return { client, jar, violations };
}

/** The newest mail-link token sent to addr, waiting for a mail of kind. */
export async function mailToken(addr: string, kind: string): Promise<string> {
  for (let i = 0; i < 100; i++) {
    const res = await fetch(`${baseUrl()}/_test/mail?to=${encodeURIComponent(addr)}`);
    if (res.ok) {
      const m = (await res.json()) as { kind: string; token: string };
      if (m.kind === kind) return m.token;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`no ${kind} mail to ${addr}`);
}

/** Waits until the newest mail to addr has kind. */
export async function mailKind(addr: string, kind: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const res = await fetch(`${baseUrl()}/_test/mail?to=${encodeURIComponent(addr)}`);
    if (res.ok && ((await res.json()) as { kind: string }).kind === kind) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`no ${kind} mail to ${addr}`);
}

export async function totpCode(secret: string): Promise<string> {
  const res = await fetch(`${baseUrl()}/_test/totp?secret=${secret}`);
  return ((await res.json()) as { code: string }).code;
}

/** Moves the server clock forward. */
export async function advance(seconds: number): Promise<void> {
  await fetch(`${baseUrl()}/_test/advance?seconds=${seconds}`, { method: "POST" });
}

export const email = (tag: string) => `${tag}-${Math.random().toString(36).slice(2, 10)}@example.test`;
