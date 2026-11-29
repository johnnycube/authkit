import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/unit/**/*.test.ts"],
    environment: "node",
    restoreMocks: true,
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/generated/**", "src/index.ts", "src/types.ts"],
      reporter: ["text", "lcov"],
      thresholds: { lines: 85, statements: 85, functions: 85, branches: 85 },
    },
  },
});
