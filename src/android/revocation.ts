import { AppCheckError } from '../errors';
import type { AppCheckStore } from '../store';
import { settleWithin } from '../util/deadline';

/** Google's list of revoked and suspended attestation certificates: `{ entries: { <serial>: { status, ... } } }`. */
const STATUS_URL = 'https://android.googleapis.com/attestation/status';
/** Store key of the copy shared between instances. */
const STORE_KEY = 'android-attestation-status';
/** Bounds on how long a download counts as fresh, whatever its Cache-Control says. */
const MIN_FRESH_SECONDS = 3600;
const MAX_FRESH_SECONDS = 86_400;
/** After a failed refresh, keep using the stale copy this long before trying again. */
const RETRY_AFTER_SECONDS = 300;
/** How long the stored copy stays available as a fallback for failed refreshes. */
const STORE_TTL_SECONDS = 14 * 86_400;
/** How old a copy that could not be refreshed may be for new attestations to be checked against it. */
const MAX_ATTESTATION_COPY_AGE_MS = STORE_TTL_SECONDS * 1000;
/** Spread over which instances refresh after the shared copy expires. */
const REFRESH_JITTER_MS = 10 * 60 * 1000;
/** A hung download must not hold an attestation request open. */
const FETCH_TIMEOUT_MS = 10_000;
/** How long a download counts as under way: its timeout, plus a margin. */
const PENDING_MS = FETCH_TIMEOUT_MS + 5_000;

/** A downloaded list, as kept in the store (JSON). */
interface Snapshot {
  /** Listed serial numbers, as `normalizeSerial` returns them. */
  serials: string[];
  /** Unix ms until which the list needs no refresh. */
  freshUntil: number;
  /** Unix ms when the list was downloaded. Missing in copies stored by older versions. */
  fetchedAt?: number;
}

/** The status list as last seen, and how old it is. */
export interface RevocationSnapshot {
  serials: ReadonlySet<string>;
  /** Unix ms when the list was downloaded, if known. */
  fetchedAt?: number;
  /** True when the list is past its freshness and could not be refreshed. */
  stale: boolean;
}

export interface RevocationListOptions {
  /** Override for tests or custom egress. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** Where to download the list. Defaults to Google's. */
  url?: string;
}

/**
 * Google's attestation certificate status list: a static, publicly cacheable JSON
 * file. It is fetched about once a day and shared between instances through the
 * store; if a refresh fails, the previous copy keeps being used.
 */
export class RevocationList {
  /** The copy this instance uses. */
  private current?: { serials: Set<string>; freshUntil: number; fetchedAt?: number; stale: boolean };
  /**
   * The download this instance has under way, if any: when it started, and a promise that
   * resolves (it never rejects) when it is over. Concurrent requests keep using the copy
   * they have, or wait for this download when they have none, instead of starting more.
   * It stops counting once `startedAt` is too far back, and nobody waits for it longer than
   * that, so a download that never settles blocks neither refreshes nor the requests waiting.
   */
  private pending?: { startedAt: number; done: Promise<void> };
  /** When a download last failed while no copy was available, to back off from retrying. */
  private failedWithoutCopyAt?: number;
  /** What that download failed with. */
  private failure?: unknown;

  constructor(private readonly options: RevocationListOptions = {}) {}

  /** The revoked serials; throws `provider_unavailable` when no copy can be obtained. */
  async load(store: AppCheckStore | undefined, nowMs: number): Promise<ReadonlySet<string>> {
    return (await this.snapshot(store, nowMs)).serials;
  }

  /**
   * Like `load`, and says whether the copy is stale. An instance downloads at most once
   * at a time, and instances pick up each other's copies from the store; each waits a
   * random few minutes past the shared expiry, so usually one of them refreshes for all.
   */
  async snapshot(store: AppCheckStore | undefined, nowMs: number): Promise<RevocationSnapshot> {
    if (this.current && this.current.freshUntil > nowMs) return this.view(nowMs);

    if (store) {
      const shared = parseSnapshot(await store.get(STORE_KEY).catch(() => null));
      if (shared && (!this.current || shared.freshUntil > this.current.freshUntil)) {
        this.current = {
          serials: new Set(shared.serials),
          freshUntil: shared.freshUntil + Math.floor(Math.random() * REFRESH_JITTER_MS),
          fetchedAt: shared.fetchedAt,
          stale: false,
        };
        if (this.current.freshUntil > nowMs) return this.view(nowMs);
      }
    }

    let pending = this.pending && nowMs - this.pending.startedAt < PENDING_MS ? this.pending : undefined;
    if (this.current && pending) return this.view(nowMs);
    if (!pending) {
      if (!this.current && this.failedWithoutCopyAt !== undefined && nowMs - this.failedWithoutCopyAt < RETRY_AFTER_SECONDS * 1000) {
        throw new AppCheckError('provider_unavailable', 'attestation status list could not be fetched recently');
      }
      const started = { startedAt: nowMs, done: this.refresh(store, nowMs) };
      void started.done.then(() => {
        if (this.pending === started) this.pending = undefined;
      });
      this.pending = pending = started;
    }
    await settleWithin(pending.done, PENDING_MS - (nowMs - pending.startedAt));
    // Without any copy there is nothing to check revocation against: fail closed.
    if (!this.current) {
      throw new AppCheckError('provider_unavailable', 'attestation status list could not be fetched', { cause: this.failure });
    }
    return this.view(nowMs);
  }

  /**
   * Like `snapshot`, to check a new attestation against: a copy that could not be refreshed
   * for 14 days no longer stands in for the list, which is `provider_unavailable` until it
   * downloads again. (Refreshes of registered keys keep using any copy, revocations and all.)
   */
  async attestationSnapshot(store: AppCheckStore | undefined, nowMs: number): Promise<RevocationSnapshot> {
    const snapshot = await this.snapshot(store, nowMs);
    if (snapshot.fetchedAt !== undefined && nowMs - snapshot.fetchedAt > MAX_ATTESTATION_COPY_AGE_MS) {
      throw new AppCheckError('provider_unavailable', 'attestation status list could not be refreshed for 14 days');
    }
    return snapshot;
  }

  /**
   * Downloads the list, adopts it and shares it through the store. When the download
   * fails, the copy at hand stays in use, marked stale, and is retried after a while.
   * Never rejects: callers read the outcome from `current`.
   */
  private async refresh(store: AppCheckStore | undefined, nowMs: number): Promise<void> {
    try {
      const snapshot = await this.download(nowMs);
      this.current = { serials: new Set(snapshot.serials), freshUntil: snapshot.freshUntil, fetchedAt: snapshot.fetchedAt, stale: false };
      this.failedWithoutCopyAt = undefined;
      this.failure = undefined;
      if (store) {
        await store.put(STORE_KEY, JSON.stringify(snapshot), { ttlSeconds: STORE_TTL_SECONDS }).catch(() => undefined);
      }
    } catch (error) {
      if (!this.current) {
        this.failedWithoutCopyAt = nowMs;
        this.failure = error;
        return;
      }
      this.current.freshUntil = nowMs + RETRY_AFTER_SECONDS * 1000;
      this.current.stale = true;
    }
  }

  /** The current copy as callers see it: stale once past its freshness. */
  private view(nowMs: number): RevocationSnapshot {
    const current = this.current!;
    return { serials: current.serials, fetchedAt: current.fetchedAt, stale: current.stale || current.freshUntil <= nowMs };
  }

  /** Downloads the list. It stays fresh for its Cache-Control max-age minus its Age, within the bounds above. */
  private async download(nowMs: number): Promise<Snapshot> {
    const response = await (this.options.fetch ?? fetch)(this.options.url ?? STATUS_URL, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`status list returned ${response.status}`);
    const body = (await response.json()) as { entries?: Record<string, { status?: string }> };
    if (!body?.entries || typeof body.entries !== 'object' || Array.isArray(body.entries)) {
      throw new Error('status list is malformed');
    }
    // Every listed certificate is REVOKED or SUSPENDED; neither may be trusted.
    const serials = Object.keys(body.entries).map(normalizeSerial);
    // The directive itself, in any case: not the tail of another one's name.
    const maxAge = Number(/(?:^|[\s,])max-age=(\d+)/i.exec(response.headers.get('cache-control') ?? '')?.[1] ?? MAX_FRESH_SECONDS);
    // A cached copy may already be hours old when it arrives.
    const age = Number(response.headers.get('age') ?? 0) || 0;
    const freshSeconds = Math.min(MAX_FRESH_SECONDS, Math.max(MIN_FRESH_SECONDS, maxAge - age));
    return { serials, freshUntil: nowMs + freshSeconds * 1000, fetchedAt: nowMs };
  }
}

/** The form serial numbers are compared in: lowercase, no leading zeros. */
export function normalizeSerial(serial: string): string {
  return serial.trim().toLowerCase().replace(/^0+(?=.)/, '');
}

/** Reads the copy kept in the store; `undefined` when there is none or it is unreadable. */
function parseSnapshot(value: string | null): Snapshot | undefined {
  if (!value) return undefined;
  try {
    const parsed = JSON.parse(value) as Partial<Snapshot>;
    if (Array.isArray(parsed.serials) && typeof parsed.freshUntil === 'number') {
      // Copies stored by older versions lack fetchedAt: assume a full freshness period before expiry.
      const fetchedAt = typeof parsed.fetchedAt === 'number' ? parsed.fetchedAt : parsed.freshUntil - MAX_FRESH_SECONDS * 1000;
      return { serials: parsed.serials.filter((serial) => typeof serial === 'string'), freshUntil: parsed.freshUntil, fetchedAt };
    }
  } catch {
    // fall through
  }
  return undefined;
}
