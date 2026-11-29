import { describe, expect, it, vi } from "vitest";

vi.mock("altcha/lib", () => ({
  pbkdf2: { deriveKey: vi.fn() },
  solveChallenge: vi.fn(),
  solveChallengeWorkers: vi.fn(),
}));

const lib = await import("altcha/lib");
const { solveAltcha } = await import("../../src/altcha.js");
const fx = await import("../support/fixtures.js");

describe("altcha workers", () => {
  it("solves with the given workers", async () => {
    vi.mocked(lib.solveChallengeWorkers).mockResolvedValue({ counter: 3, derivedKey: "ab" });
    const worker = {} as Worker;
    const createWorker = vi.fn(() => worker);
    const payload = await solveAltcha(fx.altchaChallenge, { createWorker, concurrency: 2 });
    const opts = vi.mocked(lib.solveChallengeWorkers).mock.calls[0]?.[0];
    expect(opts?.concurrency).toBe(2);
    expect(await opts?.createWorker("PBKDF2/SHA-256")).toBe(worker);
    expect(JSON.parse(atob(payload)).solution).toEqual({ counter: 3, derivedKey: "ab" });
  });

  it("defaults the concurrency", async () => {
    vi.mocked(lib.solveChallengeWorkers).mockResolvedValue({ counter: 3, derivedKey: "ab" });
    await solveAltcha(fx.altchaChallenge, { createWorker: () => ({}) as Worker });
    const n = vi.mocked(lib.solveChallengeWorkers).mock.calls.at(-1)?.[0].concurrency ?? 0;
    expect(n).toBeGreaterThan(0);
    expect(n).toBeLessThanOrEqual(8);
  });

  it("fails when no solution is found", async () => {
    vi.mocked(lib.solveChallenge).mockResolvedValue(null);
    await expect(solveAltcha(fx.altchaChallenge)).rejects.toMatchObject({ code: "altcha_failed" });
  });
});
