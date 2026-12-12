// `AppCheckStore` on D1. D1 is strongly consistent and runs each statement atomically, so
// `add` is a single conditional upsert: a challenge or proof nonce is used once, even by
// concurrent requests in different locations. (Workers KV is neither: it does not fit here.)
// Reads skip expired rows; `purge`, run by the cron trigger, deletes them.
// Table: migrations/0001_app_check_store.sql.

import type { AppCheckStore } from '@chillcrab/app-check';

const GET = 'SELECT value FROM app_check_store WHERE key = ?1 AND (expires_at IS NULL OR expires_at > ?2)';
const PUT = `INSERT INTO app_check_store (key, value, expires_at) VALUES (?1, ?2, ?3)
  ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at`;
// Inserts, or takes over a row that has expired; a live row is left alone (no change).
const ADD = `${PUT} WHERE app_check_store.expires_at IS NOT NULL AND app_check_store.expires_at <= ?4`;
const DELETE = 'DELETE FROM app_check_store WHERE key = ?1';
const PURGE = 'DELETE FROM app_check_store WHERE key IN (SELECT key FROM app_check_store WHERE expires_at <= ?1 LIMIT ?2)';

export class D1Store implements AppCheckStore {
  readonly #db: D1Database;
  readonly #now: () => number;

  constructor(db: D1Database, now: () => number = Date.now) {
    this.#db = db;
    this.#now = now;
  }

  async get(key: string): Promise<string | null> {
    const row = await this.#db.prepare(GET).bind(key, this.#now()).first<{ value: string }>();
    return row?.value ?? null;
  }

  async put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void> {
    await this.#db.prepare(PUT).bind(key, value, this.#expiresAt(this.#now(), options)).run();
  }

  async delete(key: string): Promise<void> {
    await this.#db.prepare(DELETE).bind(key).run();
  }

  async add(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean> {
    const now = this.#now();
    const result = await this.#db.prepare(ADD).bind(key, value, this.#expiresAt(now, options), now).run();
    return result.meta.changes > 0;
  }

  /** Deletes up to `limit` expired rows and returns how many it deleted. */
  async purge(limit = 5000): Promise<number> {
    const result = await this.#db.prepare(PURGE).bind(this.#now(), limit).run();
    return result.meta.changes;
  }

  #expiresAt(now: number, options?: { ttlSeconds?: number }): number | null {
    return options?.ttlSeconds === undefined ? null : now + options.ttlSeconds * 1000;
  }
}
