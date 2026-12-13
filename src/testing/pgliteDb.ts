import { PGlite } from "@electric-sql/pglite";
import type { Db, QueryResult } from "../db/db.js";

/** A real in-memory Postgres for tests, so SQL is checked without Docker. */
export async function createPgliteDb(): Promise<Db> {
  const pglite = new PGlite();
  await pglite.waitReady;

  return {
    query: <T>(text: string, params?: unknown[]) =>
      pglite.query(text, params) as unknown as Promise<QueryResult<T>>,
    exec: async (sql) => {
      await pglite.exec(sql);
    },
    transaction: (fn) =>
      pglite.transaction((tx) =>
        fn({
          query: <T>(text: string, params?: unknown[]) =>
            tx.query(text, params) as unknown as Promise<QueryResult<T>>,
          exec: async (sql) => {
            await tx.exec(sql);
          },
          transaction: () => {
            throw new Error("Nested transactions are not supported");
          },
          close: async () => {},
        })
      ),
    close: () => pglite.close(),
  };
}

/** Drops everything so the next test starts clean without booting a new database. */
export async function resetDb(db: Db): Promise<void> {
  await db.exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
}