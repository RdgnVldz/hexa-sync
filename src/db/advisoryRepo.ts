import type { Advisory } from "../connectors/types.js";
import type { Db } from "./db.js";

export interface UpsertCounts {
  inserted: number;
  updated: number;
  /** Rows we already had with the same or newer updated_at. */
  unchanged: number;
}

/**
 * Saves one page of advisories in a single transaction.
 * Safe to run again with the same data (idempotent), and older data never overwrites newer data.
 */
export async function upsertAdvisories(db: Db, advisories: Advisory[]): Promise<UpsertCounts> {
  const counts: UpsertCounts = { inserted: 0, updated: 0, unchanged: 0 };

  await db.transaction(async (tx) => {
    for (const a of advisories) {
      const result = await tx.query<{ inserted: boolean }>(
        `INSERT INTO advisories (
           source, external_id, cve_id, title, description, severity, cvss_score,
           url, published_at, updated_at, withdrawn_at, synced_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
         ON CONFLICT (source, external_id) DO UPDATE SET
           cve_id       = EXCLUDED.cve_id,
           title        = EXCLUDED.title,
           description  = EXCLUDED.description,
           severity     = EXCLUDED.severity,
           cvss_score   = EXCLUDED.cvss_score,
           url          = EXCLUDED.url,
           published_at = EXCLUDED.published_at,
           updated_at   = EXCLUDED.updated_at,
           withdrawn_at = EXCLUDED.withdrawn_at,
           synced_at    = now()
         WHERE advisories.updated_at < EXCLUDED.updated_at
         RETURNING (xmax = 0) AS inserted`,
        [
          a.source,
          a.externalId,
          a.cveId,
          a.title,
          a.description,
          a.severity,
          a.cvssScore,
          a.url,
          a.publishedAt,
          a.updatedAt,
          a.withdrawnAt,
        ]
      );

      if (result.rows.length === 0) {
        counts.unchanged++;
        continue;
      }
      if (result.rows[0].inserted) counts.inserted++;
      else counts.updated++;

      // The affected packages are replaced as a set.
      await tx.query(`DELETE FROM advisory_packages WHERE source = $1 AND external_id = $2`, [
        a.source,
        a.externalId,
      ]);
      for (const p of a.packages) {
        await tx.query(
          `INSERT INTO advisory_packages
             (source, external_id, ecosystem, name, vulnerable_range, patched_version)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT DO NOTHING`,
          [a.source, a.externalId, p.ecosystem, p.name, p.vulnerableRange ?? "", p.patchedVersion]
        );
      }
    }
  });

  return counts;
}