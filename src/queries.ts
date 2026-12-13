import type { Db } from "./db/db.js";

export async function countBySeverity(db: Db) {
  const { rows } = await db.query<{ severity: string; count: number }>(
    `SELECT severity, COUNT(*)::int AS count
       FROM advisories
      WHERE withdrawn_at IS NULL
      GROUP BY severity
      ORDER BY CASE severity
                 WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                 WHEN 'low' THEN 4 ELSE 5
               END`
  );
  return rows;
}

export async function topAffectedPackages(db: Db, limit = 10) {
  const { rows } = await db.query<{
    ecosystem: string;
    name: string;
    advisories: number;
    max_cvss: string | null;
  }>(
    `SELECT p.ecosystem,
            p.name,
            COUNT(DISTINCT (a.source, a.external_id))::int AS advisories,
            MAX(a.cvss_score) AS max_cvss
       FROM advisory_packages p
       JOIN advisories a
         ON a.source = p.source AND a.external_id = p.external_id
      WHERE a.withdrawn_at IS NULL
      GROUP BY p.ecosystem, p.name
      ORDER BY advisories DESC, p.name
      LIMIT $1`,
    [limit]
  );
  return rows;
}

/** High and critical issues that have no fixed version yet. */
export async function unpatchedSerious(db: Db, limit = 20) {
  const { rows } = await db.query<{
    source: string;
    external_id: string;
    title: string;
    severity: string;
    ecosystem: string;
    name: string;
  }>(
    `SELECT a.source, a.external_id, a.title, a.severity, p.ecosystem, p.name
       FROM advisories a
       JOIN advisory_packages p
         ON p.source = a.source AND p.external_id = a.external_id
      WHERE a.severity IN ('critical', 'high')
        AND p.patched_version IS NULL
        AND a.withdrawn_at IS NULL
      ORDER BY a.published_at DESC
      LIMIT $1`,
    [limit]
  );
  return rows;
}