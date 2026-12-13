import type { Advisory } from "../connectors/types.js";
import type { Db } from "../db/db.js";
import { upsertAdvisories } from "../db/advisoryRepo.js";
import { RateLimitError } from "../http/client.js";

export interface SyncResult {
  source: string;
  status: "completed" | "rate_limited" | "failed";
  pages: number;
  inserted: number;
  updated: number;
  unchanged: number;
  checkpoint: string | null;
  retryAt?: string;
  error?: string;
}

export interface SyncOptions {
  db: Db;
  source: string;
  /**
   * Must return advisories ordered by updated time, oldest first, starting at `since` (inclusive).
   * That ordering is what makes the checkpoint safe to resume from.
   */
  fetchPages: (since: string | null) => AsyncGenerator<Advisory[], void, void>;
}

export async function runSync({ db, source, fetchPages }: SyncOptions): Promise<SyncResult> {
  await db.query(`INSERT INTO sync_state (source) VALUES ($1) ON CONFLICT (source) DO NOTHING`, [
    source,
  ]);

  const state = await db.query<{ checkpoint: Date | null }>(
    `SELECT checkpoint FROM sync_state WHERE source = $1`,
    [source]
  );
  const startCheckpoint = state.rows[0].checkpoint ? state.rows[0].checkpoint.toISOString() : null;

  await db.query(
    `UPDATE sync_state
        SET status = 'running', last_run_at = now(), last_error = NULL, retry_at = NULL
      WHERE source = $1`,
    [source]
  );

  const result: SyncResult = {
    source,
    status: "completed",
    pages: 0,
    inserted: 0,
    updated: 0,
    unchanged: 0,
    checkpoint: startCheckpoint,
  };

  try {
    for await (const page of fetchPages(startCheckpoint)) {
      if (page.length === 0) continue;

      const counts = await upsertAdvisories(db, page);
      result.pages++;
      result.inserted += counts.inserted;
      result.updated += counts.updated;
      result.unchanged += counts.unchanged;

      // Save progress after every page, so a crash or rate limit loses at most one page.
      const newest = page.reduce(
        (max, a) => (Date.parse(a.updatedAt) > Date.parse(max) ? a.updatedAt : max),
        page[0].updatedAt
      );
      await db.query(
        `UPDATE sync_state
            SET checkpoint   = GREATEST(COALESCE(checkpoint, $2::timestamptz), $2::timestamptz),
                items_synced = items_synced + $3
          WHERE source = $1`,
        [source, newest, counts.inserted + counts.updated]
      );
      result.checkpoint =
        result.checkpoint && Date.parse(result.checkpoint) > Date.parse(newest)
          ? result.checkpoint
          : new Date(newest).toISOString();
    }

    await db.query(`UPDATE sync_state SET status = 'completed' WHERE source = $1`, [source]);
    return result;
  } catch (err) {
    if (err instanceof RateLimitError) {
      result.status = "rate_limited";
      result.retryAt = err.retryAt.toISOString();
      await db.query(
        `UPDATE sync_state SET status = 'rate_limited', retry_at = $2, last_error = $3 WHERE source = $1`,
        [source, err.retryAt.toISOString(), err.message]
      );
      return result;
    }

    const message = err instanceof Error ? err.message : String(err);
    result.status = "failed";
    result.error = message;
    await db.query(`UPDATE sync_state SET status = 'failed', last_error = $2 WHERE source = $1`, [
      source,
      message.slice(0, 500),
    ]);
    return result;
  }
}