import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";
import type { SolveAltchaOptions } from "./altcha.js";
import { isAuthkitError } from "./errors.js";
import { createSessionStore, type SessionStore } from "./session.js";
import { Transport } from "./transport.js";
import type {
  Account,
  AltchaChallenge,
  ChangePasswordInput,
  EmailWithAltcha,
  ExportDocument,
  Identity,
  Language,
  LoginInput,
  LoginResponse,
  OAuthMode,
  OAuthProvider,
  Passkey,
  ReauthInput,
  RegisterInput,
  SecondFactorInput,
  Session,
  User,
} from "./types.js";
import { browserWebAuthn, ceremony, publicKeyOptions, type WebAuthnAdapter } from "./webauthn.js";

export interface AuthClientOptions {
  /** The API host, e.g. https://api.example.com; '' for the same origin. */
  baseUrl: string;
  /** fetch implementation; default globalThis.fetch. */
  fetch?: typeof fetch | undefined;
  /** WebAuthn ceremonies; default @simplewebauthn/browser. */
  webauthn?: WebAuthnAdapter | undefined;
  /** Load the session on the first store subscription in a browser; default true. */
  autoRefresh?: boolean | undefined;
  /** Navigation for OAuth redirects; default window.location.assign. */
  navigate?: ((url: string) => void) | undefined;
}

export interface OAuthStartInput {
  mode: OAuthMode;
  language?: Language;
}

export interface AuthClient {
  /** Observable of the signed-in account, a Svelte store. */
  readonly session: SessionStore;
  /** URL of GET /auth/altcha, for the ALTCHA widget's `challenge` attribute. */
  readonly altchaChallengeUrl: string;
  /** The CSRF token for X-CSRF-Token; force refetches it. */
  csrfToken(force?: boolean): Promise<string>;
  /** fetch with credentials and the CSRF header on unsafe methods, for the project's own API (e.g. connect-web). */
  fetch: typeof fetch;

  getAltchaChallenge(): Promise<AltchaChallenge>;
  /** Fetches and solves a challenge; returns the payload for the `altcha` field. */
  solveAltcha(opts?: SolveAltchaOptions): Promise<string>;

  register(input: RegisterInput): Promise<void>;
  /**
   * Confirms the address with the mailed token and the account's password. On password_mismatch nothing is verified:
   * offer requestPasswordReset.
   */
  verifyEmail(input: { token: string; password: string }): Promise<void>;
  resendVerification(input: EmailWithAltcha): Promise<void>;

  login(input: LoginInput): Promise<LoginResponse>;
  /** Second factor with { code } or { recovery_code }. */
  loginSecondFactor(input: SecondFactorInput): Promise<LoginResponse>;
  /** Second factor with a passkey. */
  loginWithPasskey(): Promise<LoginResponse>;
  /** Cancels the pending deletion after a restore_required login and signs in. */
  restoreAccount(): Promise<LoginResponse>;
  /** Passwordless login with a discoverable passkey; autofill uses conditional mediation. */
  passkeyLogin(opts?: { autofill?: boolean }): Promise<LoginResponse>;
  logout(): Promise<void>;
  logoutAll(): Promise<void>;

  listSessions(): Promise<Session[]>;
  revokeSession(id: string): Promise<void>;

  requestPasswordReset(input: EmailWithAltcha): Promise<void>;
  confirmPasswordReset(input: { token: string; password: string }): Promise<void>;
  changePassword(input: ChangePasswordInput): Promise<void>;

  requestEmailChange(email: string): Promise<void>;
  /** Needs a session of the account that asked: after unauthorized or wrong_account sign in and call it again. */
  confirmEmailChange(token: string): Promise<void>;
  revertEmailChange(token: string): Promise<void>;

  listPasskeys(): Promise<Passkey[]>;
  registerPasskey(opts?: { name?: string }): Promise<Passkey>;
  renamePasskey(id: string, name: string): Promise<void>;
  deletePasskey(id: string): Promise<void>;

  enrollTotp(): Promise<{ secret: string; otpauth_url: string }>;
  confirmTotp(code: string): Promise<string[]>;
  disableTotp(): Promise<void>;
  regenerateRecoveryCodes(): Promise<string[]>;

  listOAuthProviders(): Promise<OAuthProvider[]>;
  /** Starts an OAuth flow and returns the provider URL. */
  startOAuth(provider: string, input: OAuthStartInput): Promise<string>;
  /** Starts an OAuth flow and navigates to the provider. */
  redirectToOAuth(provider: string, input: OAuthStartInput): Promise<void>;
  listIdentities(): Promise<Identity[]>;
  /** Links a provider identity to the signed-in account (navigates away). */
  linkIdentity(provider: string, language?: Language): Promise<void>;
  unlinkIdentity(id: string): Promise<void>;

  /** Sudo mode with { password }, { code } or { recovery_code }; returns the end of the window. */
  reauth(input: ReauthInput): Promise<string>;
  reauthWithPasskey(): Promise<string>;
  /**
   * Sudo mode through a new login at a linked OpenID Connect provider (navigates away). Plain OAuth 2.0 providers
   * answer reauth_unsupported; the result page gets reauth_not_fresh when the provider confirms no new login.
   */
  reauthWithOAuth(provider: string, language?: Language): Promise<void>;
  /** Runs action; on reauth_required runs reauthenticate (e.g. a password prompt) and retries once. */
  withReauth<T>(action: () => Promise<T>, reauthenticate: () => Promise<unknown>): Promise<T>;

  /** Schedules deletion; returns the purge date. Signs out. */
  requestDeletion(): Promise<string>;
  cancelDeletion(token: string): Promise<void>;
  exportData(): Promise<ExportDocument>;

  getAccount(): Promise<Account>;
  updateAccount(input: { language: Language }): Promise<User>;
}

/** Creates a client for one authkit API host. */
export function createAuthClient(opts: AuthClientOptions): AuthClient {
  const wa = opts.webauthn ?? browserWebAuthn;
  let session: SessionStore | undefined;
  // A write that a password change in another tab overtakes gets 401 too, while the session goes on: ask once. Only
  // a 401 to that question ends it; without an answer the state stays.
  const onUnauthorized = (path: string) =>
    path === "/account" ? session?.clear() : session?.refresh().catch(() => undefined);
  const t = new Transport({ baseUrl: opts.baseUrl, fetch: opts.fetch, onUnauthorized });
  const store = createSessionStore({ load: () => t.call("getAccount"), autoRefresh: opts.autoRefresh });
  session = store;
  const navigate =
    opts.navigate ??
    ((url: string) => {
      window.location.assign(url);
    });

  // Account details changed; failures leave the store as it was.
  const changed = async () => {
    await store.refresh().catch(() => undefined);
  };
  // A successful login carries the full account, so no GET /account is needed.
  const loggedIn = async (r: LoginResponse) => {
    if (r.status === "ok" && r.user) {
      store.signIn(r.user);
    } else if (r.status === "ok") {
      await changed();
    }
    return r;
  };
  const ended = () => store.clear();

  const startOAuth = async (provider: string, input: OAuthStartInput) =>
    (await t.call("startOAuth", { params: { provider }, body: input })).redirect_url;
  const redirectToOAuth = async (provider: string, input: OAuthStartInput) => {
    navigate(await startOAuth(provider, input));
  };
  const withLanguage = (mode: OAuthMode, language?: Language): OAuthStartInput =>
    language === undefined ? { mode } : { mode, language };

  return {
    session: store,
    altchaChallengeUrl: t.url("/auth/altcha"),
    csrfToken: (force) => t.csrfToken(force),
    fetch: (input, init) => t.fetch(input, init),

    getAltchaChallenge: () => t.call("getAltchaChallenge"),
    async solveAltcha(o) {
      const [challenge, { solveAltcha }] = await Promise.all([t.call("getAltchaChallenge"), import("./altcha.js")]);
      return solveAltcha(challenge, o);
    },

    async register(body) {
      await t.call("register", { body });
    },
    async verifyEmail(body) {
      await t.call("verifyEmail", { body });
    },
    async resendVerification(body) {
      await t.call("resendVerification", { body });
    },

    login: async (body) => loggedIn(await t.call("login", { body })),
    loginSecondFactor: async (body) => loggedIn(await t.call("loginTotp", { body })),
    async loginWithPasskey() {
      const begin = await t.call("loginPasskeyBegin");
      const credential = await ceremony(() =>
        wa.startAuthentication({ optionsJSON: publicKeyOptions<PublicKeyCredentialRequestOptionsJSON>(begin.options) }),
      );
      return loggedIn(await t.call("loginPasskeyFinish", { body: { credential: { ...credential } } }));
    },
    restoreAccount: async () => loggedIn(await t.call("loginRestore")),
    async passkeyLogin(o = {}) {
      const begin = await t.call("passkeyLoginBegin");
      const optionsJSON = publicKeyOptions<PublicKeyCredentialRequestOptionsJSON>(begin.options);
      const credential = await ceremony(() =>
        wa.startAuthentication(o.autofill ? { optionsJSON, useBrowserAutofill: true } : { optionsJSON }),
      );
      const body = { credential: { ...credential }, ...(begin.ceremony_id ? { ceremony_id: begin.ceremony_id } : {}) };
      return loggedIn(await t.call("passkeyLoginFinish", { body }));
    },
    async logout() {
      await t.call("logout");
      ended();
    },
    async logoutAll() {
      await t.call("logoutAll");
      ended();
    },

    listSessions: async () => (await t.call("listSessions")).sessions,
    async revokeSession(id) {
      await t.call("revokeSession", { params: { id } });
      await changed();
    },

    async requestPasswordReset(body) {
      await t.call("requestPasswordReset", { body });
    },
    async confirmPasswordReset(body) {
      await t.call("confirmPasswordReset", { body });
      ended();
    },
    async changePassword(body) {
      await t.call("changePassword", { body });
      await changed();
    },

    async requestEmailChange(email) {
      await t.call("requestEmailChange", { body: { email } });
    },
    async confirmEmailChange(token) {
      await t.call("confirmEmailChange", { body: { token } });
      await changed();
    },
    async revertEmailChange(token) {
      await t.call("revertEmailChange", { body: { token } });
      ended();
    },

    listPasskeys: async () => (await t.call("listPasskeys")).passkeys,
    async registerPasskey(o = {}) {
      const begin = await t.call("registerPasskeyBegin");
      const credential = await ceremony(() =>
        wa.startRegistration({ optionsJSON: publicKeyOptions<PublicKeyCredentialCreationOptionsJSON>(begin.options) }),
      );
      const body = {
        credential: { ...credential },
        ...(begin.ceremony_id ? { ceremony_id: begin.ceremony_id } : {}),
        ...(o.name !== undefined ? { name: o.name } : {}),
      };
      const passkey = await t.call("registerPasskeyFinish", { body });
      await changed();
      return passkey;
    },
    async renamePasskey(id, name) {
      await t.call("renamePasskey", { params: { id }, body: { name } });
    },
    async deletePasskey(id) {
      await t.call("deletePasskey", { params: { id } });
      await changed();
    },

    enrollTotp: () => t.call("enrollTotp"),
    async confirmTotp(code) {
      const r = await t.call("confirmTotp", { body: { code } });
      await changed();
      return r.recovery_codes;
    },
    async disableTotp() {
      await t.call("disableTotp");
      await changed();
    },
    async regenerateRecoveryCodes() {
      const r = await t.call("regenerateRecoveryCodes");
      await changed();
      return r.recovery_codes;
    },

    listOAuthProviders: async () => (await t.call("listOAuthProviders")).providers,
    startOAuth,
    redirectToOAuth,
    listIdentities: async () => (await t.call("listIdentities")).identities,
    linkIdentity: (provider, language) => redirectToOAuth(provider, withLanguage("link", language)),
    async unlinkIdentity(id) {
      await t.call("unlinkIdentity", { params: { id } });
      await changed();
    },

    async reauth(body) {
      const r = await t.call("reauthenticate", { body });
      await changed();
      return r.reauthenticated_until;
    },
    async reauthWithPasskey() {
      const begin = await t.call("reauthPasskeyBegin");
      const credential = await ceremony(() =>
        wa.startAuthentication({ optionsJSON: publicKeyOptions<PublicKeyCredentialRequestOptionsJSON>(begin.options) }),
      );
      const body = { credential: { ...credential }, ...(begin.ceremony_id ? { ceremony_id: begin.ceremony_id } : {}) };
      const r = await t.call("reauthPasskeyFinish", { body });
      await changed();
      return r.reauthenticated_until;
    },
    reauthWithOAuth: (provider, language) => redirectToOAuth(provider, withLanguage("reauth", language)),
    async withReauth(action, reauthenticate) {
      try {
        return await action();
      } catch (err) {
        if (!isAuthkitError(err, "reauth_required")) {
          throw err;
        }
        await reauthenticate();
        return action();
      }
    },

    async requestDeletion() {
      const r = await t.call("requestDeletion");
      ended();
      return r.deletion_scheduled_for;
    },
    async cancelDeletion(token) {
      await t.call("cancelDeletion", { body: { token } });
    },
    exportData: () => t.call("exportData"),

    getAccount: () => t.call("getAccount"),
    async updateAccount(body) {
      const user = await t.call("updateAccount", { body });
      await changed();
      return user;
    },
  };
}
