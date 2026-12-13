import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The in-memory Postgres needs a few seconds to start the first time.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});