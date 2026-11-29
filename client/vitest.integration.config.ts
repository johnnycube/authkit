import { defineConfig } from "vitest/config";

// Runs against the real Go server (test/server); needs Go and Postgres (AUTHKIT_TEST_DATABASE_URL or podman/docker).
export default defineConfig({
  test: {
    include: ["test/integration/**/*.test.ts"],
    environment: "node",
    globalSetup: ["test/integration/global-setup.ts"],
    testTimeout: 60_000,
    hookTimeout: 300_000,
    fileParallelism: false,
  },
});
