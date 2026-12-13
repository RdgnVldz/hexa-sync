import pg from "pg";
import type { Db, QueryResult } from "./db.js";

export function createPgDb(connectionString: string): Db {
  const pool = new pg.Pool({ connectionString });

  return {
    query: <T>(text: string, params?: unknown[]) =>
      pool.query(text, params as unknown[]) as unknown as Promise<QueryResult<T>>,

    async exec(sql) {
      await pool.query(sql);
    },

    async transaction(fn) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const tx: Db = {
          query: <T>(text: string, params?: unknown[]) =>
            client.query(text, params as unknown[]) as unknown as Promise<QueryResult<T>>,
          exec: async (sql) => {
            await client.query(sql);
          },
          transaction: () => {
            throw new Error("Nested transactions are not supported");
          },
          close: async () => {},
        };
        const result = await fn(tx);
        await client.query("COMMIT");
        return result;
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    close: () => pool.end(),
  };
}