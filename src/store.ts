/**
 * Key-value storage for device keys, used challenges, the shared copy of the Android
 * attestation status list and, with `oneTimeProofs`, used proof nonces. Values are strings.
 *
 * Verifying a token never touches the store; verifying a proof only does with `oneTimeProofs`.
 *
 * Keys the library uses: `ios:<keyId>` and `android:<keyId>` (device key records, JSON),
 * `challenge:<id>` (used challenges), `proof:<deviceId>:<nonce>` (used proof nonces) and
 * `android-attestation-status` (the status list).
 *
 * A device key record is stored under the `deviceId` of its tokens, so `delete(deviceId)`
 * stops that key from refreshing tokens. Tokens already issued stay valid until they
 * expire (`tokenTtlSeconds`), and the app can attest a new key, which gets a new
 * `deviceId`: to shut someone out for good, block their account, not a device ID.
 */
export interface AppCheckStore {
  /** The value, or null when the key is absent or expired. */
  get(key: string): Promise<string | null>;
  /** Stores the value, replacing any other; with `ttlSeconds` it expires after that long. */
  put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Stores the value only if the key is absent (or expired) and says whether it did, in
   * one atomic step, like Redis `SET key value NX EX ttl`, so a challenge or proof nonce
   * cannot be used twice even by concurrent requests. Required with `ios` or `android`
   * (unless `oneTimeChallenges` is false) and with `oneTimeProofs`; a service that only
   * verifies tokens can leave it out.
   */
  add?(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean>;
}

/** Entries each write checks for expiry, so that expired ones go without a full sweep. */
const SWEEP_PER_WRITE = 2;

interface MemoryEntry {
  value: string;
  /** Unix ms. */
  expiresAt: number;
}

/**
 * In-process store for tests, local development and single-instance servers.
 * Not suitable when several instances serve the same app: they would not see each other's keys.
 */
export class MemoryStore implements AppCheckStore {
  private readonly entries = new Map<string, MemoryEntry>();
  /**
   * Where the sweep for expired entries stands. Each write moves it on by a few entries, and
   * a write adds at most one, so the sweep keeps coming round without ever scanning the
   * whole map at once.
   */
  private sweep?: Iterator<[string, MemoryEntry]>;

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
    const now = this.now();
    this.entries.set(key, { value, expiresAt: ttlSeconds === undefined ? Infinity : now + ttlSeconds * 1000 });
    // Entries nobody reads again would otherwise stay forever. A Map iterator carries on
    // past deletions and on to entries added since it started.
    for (let i = 0; i < SWEEP_PER_WRITE; i++) {
      this.sweep ??= this.entries.entries();
      const next = this.sweep.next();
      if (next.done) {
        this.sweep = undefined;
        break;
      }
      const [name, entry] = next.value;
      if (entry.expiresAt <= now) this.entries.delete(name);
    }
  }
}
