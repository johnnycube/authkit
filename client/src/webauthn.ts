import {
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import { AuthkitError } from "./errors.js";

/** The WebAuthn ceremonies; defaults to @simplewebauthn/browser, replaceable for tests. */
export interface WebAuthnAdapter {
  startRegistration(opts: { optionsJSON: PublicKeyCredentialCreationOptionsJSON }): Promise<RegistrationResponseJSON>;
  startAuthentication(opts: {
    optionsJSON: PublicKeyCredentialRequestOptionsJSON;
    useBrowserAutofill?: boolean;
  }): Promise<AuthenticationResponseJSON>;
}

export const browserWebAuthn: WebAuthnAdapter = { startRegistration, startAuthentication };

/** Extracts options.publicKey from a begin response. */
export function publicKeyOptions<T>(options: Record<string, unknown>): T {
  const pk = options["publicKey"];
  if (typeof pk !== "object" || pk === null) {
    throw new AuthkitError("unexpected_response", 0);
  }
  return pk as T;
}

/** Runs a ceremony and maps browser failures to webauthn_cancelled or webauthn_failed. */
export async function ceremony<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (cause) {
    if (cause instanceof AuthkitError) {
      throw cause;
    }
    const name = cause instanceof Error ? cause.name : "";
    const code = (cause as { code?: unknown } | null)?.code;
    const cancelled = name === "NotAllowedError" || name === "AbortError" || code === "ERROR_CEREMONY_ABORTED";
    throw new AuthkitError(cancelled ? "webauthn_cancelled" : "webauthn_failed", 0, { cause });
  }
}
