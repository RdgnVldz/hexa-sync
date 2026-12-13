import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Advisory } from "../connectors/types.js";
import { RateLimitError } from "../http/client.js";
import { createPgliteDb, resetDb } from "../testing/pgliteDb.js";
import { migrate } from "../db/schema.js";
import type { Db } from "../db/db.js";
import { runSync } from "./runner.js";

const make = (n: number): Advisory => ({
  source: "test",
  externalId: `ID-${n}`,
  cveId: null,
  title: `Advisory ${n}`,
  description: null,
  severity: "medium",
  cvssScore: 5,
  url: `https://example.com/${n}`,
  publishedAt: "2026-12-01T00:00:00Z",
  updatedAt: new Date(Date.parse("2026-12-01T00:00:00Z") + n * 60_000).toISOString(),
  withdrawnAt: null,
  packages: [],
});

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
});
beforeEach(async () => {
  await resetDb(db);
  await migrate(db);
});

describe("runSync", () => {
  it("saves a checkpoint after each page and resumes after a rate limit", async () => {
    const all = [1, 2, 3, 4, 5, 6].map(make);
    const seenSince: Array<string | null> = [];

    // Run 1: page 1 works, then the API says wait one hour.
    const firstRun = await runSync({
      db,
      source: "test",
      fetchPages: async function* (since) {
        seenSince.push(since);
        yield all.slice(0, 3);
        throw new RateLimitError(429, "slow down", 3_600_000);
      },
    });

    expect(firstRun.status).toBe("rate_limited");
    expect(firstRun.inserted).toBe(3);
    expect(firstRun.retryAt).toBeDefined();

    const state = await db.query<{ status: string; checkpoint: Date; retry_at: Date }>(
      `SELECT status, checkpoint, retry_at FROM sync_state WHERE source = 'test'`
    );
    expect(state.rows[0].status).toBe("rate_limited");
    expect(state.rows[0].checkpoint.toISOString()).toBe(all[2].updatedAt);

    // Run 2: starts from the checkpoint. The source includes the boundary item again (inclusive).
    const secondRun = await runSync({
      db,
      source: "test",
      fetchPages: async function* (since) {
        seenSince.push(since);
        yield all.filter((a) => Date.parse(a.updatedAt) >= Date.parse(since!));
      },
    });

    expect(seenSince).toEqual([null, all[2].updatedAt]);
    expect(secondRun.status).toBe("completed");
    expect(secondRun.inserted).toBe(3); // items 4, 5, 6
    expect(secondRun.unchanged).toBe(1); // item 3 was fetched again but is not rewritten

    const count = await db.query<{ n: number }>(`SELECT COUNT(*)::int AS n FROM advisories`);
    expect(count.rows[0].n).toBe(6);
  });

  it("records failures without losing earlier progress", async () => {
    const result = await runSync({
      db,
      source: "test",
      fetchPages: async function* () {
        yield [make(1)];
        throw new Error("connection reset");
      },
    });

    expect(result.status).toBe("failed");
    expect(result.error).toBe("connection reset");
    expect(result.inserted).toBe(1);

    const state = await db.query<{ status: string; last_error: string }>(
      `SELECT status, last_error FROM sync_state WHERE source = 'test'`
    );
    expect(state.rows[0]).toEqual({ status: "failed", last_error: "connection reset" });
  });
});