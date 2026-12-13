export interface QueryResult<T> {
  rows: T[];
}

/** The small slice of a database that the app needs. Works with pg and PGlite. */
export interface Db {
  query<T = Record<string, unknown>>(text: string, params?: unknown[]): Promise<QueryResult<T>>;
  /** Runs several statements at once (no parameters). Used for migrations. */
  exec(sql: string): Promise<void>;
  transaction<T>(fn: (tx: Db) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}