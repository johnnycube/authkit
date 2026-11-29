// ALTCHA helpers (protocol v2, the format of GET /auth/altcha). Imported lazily by the client.
import { pbkdf2, type Solution, solveChallenge, solveChallengeWorkers } from "altcha/lib";
import { AuthkitError } from "./errors.js";
import type { AltchaChallenge } from "./types.js";

const { deriveKey } = pbkdf2;

export interface SolveAltchaOptions {
  /** Aborts the search. */
  signal?: AbortSignal | undefined;
  /** Gives up after this many milliseconds; default 90 000. */
  timeout?: number | undefined;
  /** Solves in Web Workers instead of the main thread, e.g. () => new Worker(new URL("altcha/workers/pbkdf2", import.meta.url), { type: "module" }). */
  createWorker?: (() => Worker | Promise<Worker>) | undefined;
  /** Number of workers with createWorker; default navigator.hardwareConcurrency capped at 8. */
  concurrency?: number | undefined;
}

/** Solves an authkit ALTCHA challenge and returns the payload for the `altcha` request field. */
export async function solveAltcha(challenge: AltchaChallenge, opts: SolveAltchaOptions = {}): Promise<string> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  opts.signal?.addEventListener("abort", abort, { once: true });
  const base = { challenge, controller, timeout: opts.timeout ?? 90_000 };
  let solution: Solution | null;
  try {
    if (opts.createWorker) {
      const createWorker = opts.createWorker;
      const concurrency = opts.concurrency ?? Math.min(8, globalThis.navigator?.hardwareConcurrency ?? 4);
      solution = await solveChallengeWorkers({ ...base, concurrency, createWorker: () => createWorker() });
    } else {
      solution = await solveChallenge({ ...base, deriveKey });
    }
  } catch (cause) {
    throw new AuthkitError("altcha_failed", 0, { cause });
  } finally {
    opts.signal?.removeEventListener("abort", abort);
  }
  if (!solution) {
    throw new AuthkitError("altcha_failed", 0);
  }
  return encodeAltchaPayload(challenge, solution);
}

/** Base64 JSON {challenge, solution}, as the ALTCHA widget produces it. */
export function encodeAltchaPayload(challenge: AltchaChallenge, solution: Solution): string {
  const payload = { challenge: { parameters: challenge.parameters, signature: challenge.signature }, solution };
  return btoa(JSON.stringify(payload));
}

export type { Solution as AltchaSolution } from "altcha/lib";
