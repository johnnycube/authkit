// Error codes the authkit server answers with ({"error": "<code>"}).
export const serverErrorCodes = [
  "invalid_request",
  "body_too_large",
  "csrf_failed",
  "origin_forbidden",
  "rate_limited",
  "server_busy",
  "internal",
  "not_found",
  "unauthorized",
  "reauth_required",
  "invalid_email",
  "weak_password",
  "password_required",
  "password_mismatch",
  "altcha_required",
  "altcha_invalid",
  "invalid_token",
  "wrong_account",
  "invalid_credentials",
  "email_not_verified",
  "invalid_code",
  "pending_expired",
  "no_passkeys",
  "ceremony_missing",
  "ceremony_expired",
  "passkey_invalid",
  "passkey_exists",
  "email_in_use",
  "email_unchanged",
  "invalid_mode",
  "reauth_unsupported",
  "unknown_provider",
  "unsupported_language",
  "totp_enabled",
  "totp_not_pending",
  "totp_disabled",
  "last_login_method",
] as const;

export type ServerErrorCode = (typeof serverErrorCodes)[number];

/** Codes the client raises itself; their status is 0. */
export type ClientErrorCode =
  | "network_error"
  | "unexpected_response"
  | "webauthn_cancelled"
  | "webauthn_failed"
  | "altcha_failed";

export type AuthkitErrorCode = ServerErrorCode | ClientErrorCode;

export interface AuthkitErrorOptions {
  retryAfter?: number | undefined;
  altchaRequired?: boolean | undefined;
  cause?: unknown;
}

/** Every failure of the client: a server error code, or a client-side one with status 0. */
export class AuthkitError extends Error {
  override readonly name = "AuthkitError";
  /** A known code, or an unknown one a newer server sent. */
  readonly code: AuthkitErrorCode | (string & {});
  readonly status: number;
  /** Seconds from Retry-After on rate_limited, when the browser may read the header. */
  readonly retryAfter: number | undefined;
  /** On invalid_credentials or invalid_code: the next attempt needs an ALTCHA payload. */
  readonly altchaRequired: boolean;

  constructor(code: AuthkitErrorCode | (string & {}), status: number, opts: AuthkitErrorOptions = {}) {
    super(status ? `authkit: ${code} (HTTP ${status})` : `authkit: ${code}`, { cause: opts.cause });
    this.code = code;
    this.status = status;
    this.retryAfter = opts.retryAfter;
    this.altchaRequired = opts.altchaRequired ?? false;
  }

  /** True when the code is one of codes. */
  is(...codes: AuthkitErrorCode[]): boolean {
    return (codes as string[]).includes(this.code);
  }
}

/** Narrows err to an AuthkitError, optionally with one of codes. */
export function isAuthkitError(err: unknown, ...codes: AuthkitErrorCode[]): err is AuthkitError {
  return err instanceof AuthkitError && (codes.length === 0 || err.is(...codes));
}
