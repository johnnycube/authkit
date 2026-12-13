// Helpers for the frontend pages mails and the OAuth callback link to.

const tokenPattern = /^[A-Za-z0-9_-]{43}$/;

interface LocationLike {
  hash: string;
  search?: string;
}

function currentLocation(): LocationLike {
  if (typeof window === "undefined") {
    throw new TypeError("authkit: pass a location outside the browser");
  }
  return window.location;
}

/** The mail-link token from the URL fragment (#token=...), or null when absent or malformed. */
export function readLinkToken(location: LocationLike = currentLocation()): string | null {
  const token = new URLSearchParams(location.hash.replace(/^#/, "")).get("token");
  return token !== null && tokenPattern.test(token) ? token : null;
}

/** Removes the fragment from the address bar and history so the token is not kept around. */
export function clearLinkToken(): void {
  if (typeof window === "undefined" || window.location.hash === "") {
    return;
  }
  const { pathname, search } = window.location;
  window.history.replaceState(window.history.state, "", pathname + search);
}

export const oauthStatuses = [
  "ok",
  "mfa_required",
  "restore_required",
  "verification_required",
  "linked",
  "reauthenticated",
] as const;
export const oauthErrors = [
  "state_invalid",
  "access_denied",
  "provider_error",
  "email_required",
  "email_unverified",
  "account_exists",
  "identity_in_use",
  "identity_mismatch",
  "reauth_not_fresh",
] as const;

export type OAuthStatus = (typeof oauthStatuses)[number];
export type OAuthErrorCode = (typeof oauthErrors)[number];
export type OAuthResult = { ok: true; status: OAuthStatus } | { ok: false; error: OAuthErrorCode | (string & {}) };

/** Reads ?status= or ?error= on the OAuth result page; null when neither is present. */
export function readOAuthResult(location: LocationLike = currentLocation()): OAuthResult | null {
  const q = new URLSearchParams(location.search ?? "");
  const status = q.get("status");
  if (status !== null && (oauthStatuses as readonly string[]).includes(status)) {
    return { ok: true, status: status as OAuthStatus };
  }
  const error = q.get("error") ?? (status !== null ? "provider_error" : null);
  return error === null ? null : { ok: false, error };
}
