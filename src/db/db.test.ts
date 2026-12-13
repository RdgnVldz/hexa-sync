import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Advisory } from "../connectors/types.js";
import { createPgliteDb, resetDb } from "../testing/pgliteDb.js";
import { upsertAdvisories } from "./advisoryRepo.js";
import { migrate } from "./schema.js";
import { countBySeverity, topAffectedPackages, unpatchedSerious } from "../queries.js";
import type { Db } from "./db.js";

const advisory = (id: string, overrides: Partial<Advisory> = {}): Advisory => ({
  source: "github",
  externalId: id,
  cveId: null,
  title: `Title ${id}`,
  description: null,
  severity: "high",
  cvssScore: 7.5,
  url: `https://example.com/${id}`,
  publishedAt: "2026-12-01T00:00:00Z",
  updatedAt: "2026-12-02T00:00:00Z",
  withdrawnAt: null,
  packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "<4.17.21", patchedVersion: "4.17.21" }],
  ...overrides,
});

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
});
beforeEach(async () => {
  await resetDb(db);
  await migrate(db);
});

describe("upsertAdvisories", () => {
  it("inserts new rows and is idempotent when run again", async () => {
    const first = await upsertAdvisories(db, [advisory("A"), advisory("B")]);
    expect(first).toEqual({ inserted: 2, updated: 0, unchanged: 0 });

    const second = await upsertAdvisories(db, [advisory("A"), advisory("B")]);
    expect(second).toEqual({ inserted: 0, updated: 0, unchanged: 2 });

    const count = await db.query<{ n: number }>(`SELECT COUNT(*)::int AS n FROM advisories`);
    expect(count.rows[0].n).toBe(2);
  });

  it("updates a row when the source has a newer updated_at, and replaces its packages", async () => {
    await upsertAdvisories(db, [advisory("A")]);
    const result = await upsertAdvisories(db, [
      advisory("A", {
        title: "New title",
        updatedAt: "2026-12-05T00:00:00Z",
        packages: [{ ecosystem: "pip", name: "django", vulnerableRange: "<4", patchedVersion: null }],
      }),
    ]);
    expect(result.updated).toBe(1);

    const rows = await db.query<{ title: string; name: string }>(
      `SELECT a.title, p.name FROM advisories a JOIN advisory_packages p
         ON p.source = a.source AND p.external_id = a.external_id`
    );
    expect(rows.rows).toEqual([{ title: "New title", name: "django" }]);
  });

  it("never lets older data overwrite newer data", async () => {
    await upsertAdvisories(db, [advisory("A", { title: "Newest", updatedAt: "2026-12-09T00:00:00Z" })]);
    const result = await upsertAdvisories(db, [advisory("A", { title: "Old", updatedAt: "2026-12-03T00:00:00Z" })]);
    expect(result.unchanged).toBe(1);

    const row = await db.query<{ title: string }>(`SELECT title FROM advisories WHERE external_id = 'A'`);
    expect(row.rows[0].title).toBe("Newest");
  });

  it("rolls back the whole page if one row is invalid", async () => {
    const bad = advisory("BAD", { severity: "nonsense" as never });
    await expect(upsertAdvisories(db, [advisory("A"), bad])).rejects.toThrow();
    const count = await db.query<{ n: number }>(`SELECT COUNT(*)::int AS n FROM advisories`);
    expect(count.rows[0].n).toBe(0);
  });
});

describe("report queries", () => {
  it("groups, joins and filters correctly", async () => {
    await upsertAdvisories(db, [
      advisory("A", { severity: "critical", cvssScore: 9.8 }),
      advisory("B", { severity: "high" }),
      advisory("C", {
        severity: "high",
        packages: [{ ecosystem: "npm", name: "axios", vulnerableRange: "<1", patchedVersion: null }],
      }),
      advisory("D", { severity: "low", withdrawnAt: "2026-12-03T00:00:00Z" }),
    ]);

    expect(await countBySeverity(db)).toEqual([
      { severity: "critical", count: 1 },
      { severity: "high", count: 2 },
    ]);

    const top = await topAffectedPackages(db, 5);
    expect(top[0]).toMatchObject({ ecosystem: "npm", name: "lodash", advisories: 2 });

    const unpatched = await unpatchedSerious(db);
    expect(unpatched.map((r) => r.external_id)).toEqual(["C"]);
  });
});