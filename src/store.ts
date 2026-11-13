/**
 * Key-value storage for device keys (plus, when enabled, used challenges and the
 * shared copy of the Android attestation status list). Values are JSON strings.
 *
 * Only token exchanges touch the store; verifying a token on an API request never does.
 */
export interface AppCheckStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

/**
 * In-process store for tests, local development and single-instance servers.
 * Not suitable when several instances serve the same app: they would not see each other's keys.
 */
export class MemoryStore implements AppCheckStore {
  private readonly entries = new Map<string, { value: string; expiresAt: number }>();
  private writes = 0;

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
    const ttl = options?.ttlSeconds;
    this.entries.set(key, { value, expiresAt: ttl === undefined ? Infinity : this.now() + ttl * 1000 });
    // Entries nobody reads again would otherwise stay forever.
    if (++this.writes % 1024 === 0) {
      const now = this.now();
      for (const [name, entry] of this.entries) if (entry.expiresAt <= now) this.entries.delete(name);
    }
  }

  async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }
}
