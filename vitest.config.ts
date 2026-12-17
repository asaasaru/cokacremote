import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["codex/**", "node_modules/**", "dist/**"],
    // Avoid intermittent Windows fork-pool startup stalls; keep every test.
    ...(process.platform === "win32" ? { pool: "threads" as const, maxWorkers: 1, fileParallelism: false } : {}),
    testTimeout: 10_000,
    hookTimeout: 10_000,
  },
});
