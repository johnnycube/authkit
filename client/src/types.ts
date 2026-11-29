import type { components, operations } from "./generated/openapi.js";
import type { routes } from "./generated/routes.js";

type Schemas = components["schemas"];

export type User = Schemas["User"];
export type Account = Schemas["Account"];
export type Language = Schemas["Language"];
export type Session = Schemas["Session"];
export type Passkey = Schemas["Passkey"];
export type Identity = Schemas["Identity"];
export type LoginResponse = Schemas["LoginResponse"];
export type LoginStatus = LoginResponse["status"];
export type SecondFactor = NonNullable<LoginResponse["methods"]>[number];
export type CeremonyResponse = Schemas["CeremonyResponse"];
export type AltchaChallenge = Schemas["AltchaChallenge"];
export type ExportDocument = Schemas["ExportDocument"];

export type OperationId = keyof typeof routes & keyof operations;

type JsonOf<T> = T extends { content: { "application/json": infer B } } ? B : never;

/** JSON request body of an operation, never when it takes none. */
export type RequestBody<K extends OperationId> = operations[K] extends { requestBody: infer R } ? JsonOf<R> : never;

type Responses<K extends OperationId> = operations[K]["responses"];

/** Parsed success response of an operation; undefined for 204. */
export type Success<K extends OperationId> = {
  [S in keyof Responses<K>]: S extends 200 | 201 | 202 ? JsonOf<Responses<K>[S]> : S extends 204 ? undefined : never;
}[keyof Responses<K>];

export type RegisterInput = RequestBody<"register">;
export type LoginInput = RequestBody<"login">;
export type SecondFactorInput = RequestBody<"loginTotp">;
export type ReauthInput = RequestBody<"reauthenticate">;
export type ChangePasswordInput = RequestBody<"changePassword">;
export type EmailWithAltcha = RequestBody<"resendVerification">;
export type OAuthMode = RequestBody<"startOAuth">["mode"];
export type OAuthProvider = Success<"listOAuthProviders">["providers"][number];
