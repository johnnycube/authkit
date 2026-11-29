// Spec-valid sample payloads.
export const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
export const now = "2026-11-28T12:00:00Z";
export const token = "A".repeat(43);

export const user = {
  id: uuid(1),
  email: "ada@example.com",
  email_verified: true,
  language: "en" as const,
  created_at: now,
};

export const account = {
  ...user,
  has_password: true,
  totp_enabled: false,
  recovery_codes_left: 0,
  passkeys: 0,
  identities: 0,
  session_method: "password",
  oauth_providers: [],
};

export const session = {
  id: uuid(2),
  auth_method: "password",
  user_agent: "vitest",
  created_at: now,
  last_seen_at: now,
  expires_at: now,
  current: true,
};

export const passkey = { id: uuid(3), name: "Laptop", created_at: now };
export const identity = { id: uuid(4), provider: "github", email: "ada@example.com", created_at: now };
export const recoveryCodes = "abcdefghjk".split("").map((c) => `${c}bcde2-fghjk${c}`);

export const altchaChallenge = {
  parameters: {
    algorithm: "PBKDF2/SHA-256",
    nonce: "00",
    salt: "00",
    cost: 1,
    keyLength: 32,
    keyPrefix: "00",
    expiresAt: 4102444800,
  },
  signature: "sig",
};

export const creationOptions = {
  publicKey: {
    challenge: "Y2hhbGxlbmdl",
    rp: { name: "Example", id: "example.com" },
    user: { id: "dXNlcg", name: "ada@example.com", displayName: "ada@example.com" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  },
};

export const requestOptions = { publicKey: { challenge: "Y2hhbGxlbmdl", rpId: "example.com" } };

export const registration = {
  id: "cred",
  rawId: "cred",
  type: "public-key" as const,
  response: { clientDataJSON: "e30", attestationObject: "o2M", transports: [] },
  clientExtensionResults: {},
};

export const assertion = {
  id: "cred",
  rawId: "cred",
  type: "public-key" as const,
  response: { clientDataJSON: "e30", authenticatorData: "AA", signature: "AA" },
  clientExtensionResults: {},
};
