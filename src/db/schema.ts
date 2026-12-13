import type { Db } from "./db.js";

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS advisories (
  source        TEXT        NOT NULL,
  external_id   TEXT        NOT NULL,
  cve_id        TEXT,
  title         TEXT        NOT NULL,
  description   TEXT,
  severity      TEXT        NOT NULL
                CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
  cvss_score    NUMERIC(3,1),
  url           TEXT        NOT NULL,
  published_at  TIMESTAMPTZ NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL,
  withdrawn_at  TIMESTAMPTZ,
  synced_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (source, external_id)
);

CREATE INDEX IF NOT EXISTS idx_advisories_severity_published
  ON advisories (severity, published_at DESC);

CREATE INDEX IF NOT EXISTS idx_advisories_cve
  ON advisories (cve_id) WHERE cve_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS advisory_packages (
  source           TEXT NOT NULL,
  external_id      TEXT NOT NULL,
  ecosystem        TEXT NOT NULL,
  name             TEXT NOT NULL,
  vulnerable_range TEXT NOT NULL DEFAULT '',
  patched_version  TEXT,
  PRIMARY KEY (source, external_id, ecosystem, name, vulnerable_range),
  FOREIGN KEY (source, external_id)
    REFERENCES advisories (source, external_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_packages_name
  ON advisory_packages (ecosystem, name);

CREATE TABLE IF NOT EXISTS sync_state (
  source       TEXT PRIMARY KEY,
  checkpoint   TIMESTAMPTZ,
  status       TEXT        NOT NULL DEFAULT 'idle',
  last_run_at  TIMESTAMPTZ,
  last_error   TEXT,
  retry_at     TIMESTAMPTZ,
  items_synced INTEGER     NOT NULL DEFAULT 0
);
`;

export async function migrate(db: Db): Promise<void> {
  await db.exec(SCHEMA_SQL);
}