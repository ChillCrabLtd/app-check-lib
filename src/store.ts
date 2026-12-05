/**
 * Key-value storage for device keys, used challenges, the shared copy of the Android
 * attestation status list and, with `oneTimeProofs`, used proof nonces. Values are strings.
 *
 * Verifying a token never touches the store; verifying a proof only does with `oneTimeProofs`.
 *
 * Keys the library uses: `ios:<keyId>` and `android:<keyId>` (device key records, JSON),
 * `challenge:<id>` (used challenges), `proof:<deviceId>:<nonce>` (used proof nonces) and
 * `android-attestation-status` (the status list).
 */
export interface AppCheckStore {
  /** The value, or null when the key is absent or expired. */
  get(key: string): Promise<string | null>;
  /** Stores the value, replacing any other; with `ttlSeconds` it expires after that long. */
  put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Optional: stores the value only if the key is absent (or expired) and says whether it
   * did, in one atomic step, like Redis `SET key value NX EX ttl`. With it, a challenge or
   * proof nonce cannot be used twice even by concurrent requests; without it the library
   * falls back to `get` then `put`, which leaves a short race between instances.
   */
  add?(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean>;
}

/**
 * In-process store for tests, local development and single-instance servers.
 * Not suitable when several instances serve the same app: they would not see each other's keys.
 */
export class MemoryStore implements AppCheckStore {
  private readonly entries = new Map<string, { value: string; expiresAt: number }>();
  /** Every 1024th write sweeps out expired entries. */
  private writes = 0;

  /** `now`: clock override for tests, Unix milliseconds. */
  constructor(private readonly now: () => number = Date.now) {}

  async get(key: string): Promise<string | null> {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= this.now()) {
      this.entries.delete(key);
      return null;
    }
    return entry.value;
  }

  async put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void> {
    this.set(key, value, options?.ttlSeconds);
  }

  async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }

  async add(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean> {
    // No await between the check and the write, so concurrent calls cannot both succeed.
    const entry = this.entries.get(key);
    if (entry && entry.expiresAt > this.now()) return false;
    this.set(key, value, options?.ttlSeconds);
    return true;
  }

  private set(key: string, value: string, ttlSeconds: number | undefined): void {
    this.entries.set(key, { value, expiresAt: ttlSeconds === undefined ? Infinity : this.now() + ttlSeconds * 1000 });
    // Entries nobody reads again would otherwise stay forever.
    if (++this.writes % 1024 === 0) {
      const now = this.now();
      for (const [name, entry] of this.entries) if (entry.expiresAt <= now) this.entries.delete(name);
    }
  }
}
