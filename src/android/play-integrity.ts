// Play Integrity: decoding integrity tokens (locally with the Play Console response keys,
// or through Google's API) and checking the verdict they carry against a policy.

import { AppCheckError } from '../errors';
import { base64Decode, base64UrlEncode, concatBytes, equalBytes, pemToDer, utf8, utf8Decode } from '../util/bytes';
import { importEcPublicKey, sha256, src, verifyEcdsa } from '../util/crypto';
import { settleWithin } from '../util/deadline';
import { TAG, decodeOid, derChildren, expectTag, parseDer } from '../util/der';
import { checkP256Algorithm, checkP256Point } from '../util/p256';
import { ecPointFromSpki } from '../util/x509';

/** `appIntegrity.appRecognitionVerdict`; see `PlayIntegrityConfig.appRecognition`. */
export type AppRecognitionVerdict = 'PLAY_RECOGNIZED' | 'UNRECOGNIZED_VERSION' | 'UNEVALUATED';
/** A label of `deviceIntegrity.deviceRecognitionVerdict`; see `PlayIntegrityConfig.deviceIntegrity`. */
export type DeviceRecognitionLabel =
  | 'MEETS_BASIC_INTEGRITY'
  | 'MEETS_DEVICE_INTEGRITY'
  | 'MEETS_STRONG_INTEGRITY'
  | 'MEETS_VIRTUAL_INTEGRITY';
/** `accountDetails.appLicensingVerdict`; see `PlayIntegrityConfig.requireLicensed`. */
export type AppLicensingVerdict = 'LICENSED' | 'UNLICENSED' | 'UNEVALUATED';
/** `environmentDetails.playProtectVerdict`; see `PlayIntegrityConfig.playProtect`. */
export type PlayProtectVerdict = 'NO_ISSUES' | 'NO_DATA' | 'POSSIBLE_RISK' | 'MEDIUM_RISK' | 'HIGH_RISK' | 'UNEVALUATED';

/**
 * The decoded payload of a Play Integrity token: Google's `tokenPayloadExternal`.
 * Only the fields this library checks are typed; the rest are kept as received.
 */
export interface IntegrityVerdict {
  requestDetails?: {
    /** The package that requested the token. */
    requestPackageName?: string;
    /** Classic requests: the nonce the app passed, base64url. */
    nonce?: string;
    /** Standard requests: the request hash the app passed. */
    requestHash?: string;
    /** When the token was requested, Unix milliseconds. */
    timestampMillis?: string | number;
  };
  appIntegrity?: {
    appRecognitionVerdict?: AppRecognitionVerdict;
    packageName?: string;
    /** SHA-256 digests of the app signing certificates, base64url. */
    certificateSha256Digest?: string[];
    versionCode?: string | number;
  };
  deviceIntegrity?: {
    deviceRecognitionVerdict?: DeviceRecognitionLabel[];
    recentDeviceActivity?: { deviceActivityLevel?: string };
    deviceAttributes?: { sdkVersion?: number };
  };
  accountDetails?: { appLicensingVerdict?: AppLicensingVerdict };
  environmentDetails?: {
    playProtectVerdict?: PlayProtectVerdict;
    appAccessRiskVerdict?: { appsDetected?: string[] };
  };
  testingDetails?: { isTestingResponse?: boolean };
  [field: string]: unknown;
}

/** The response encryption keys from Play Console, to decode classic tokens without calling Google. */
export interface PlayIntegrityResponseKeys {
  /** Base64 AES-256 key ("Decryption key" in Play Console). */
  decryptionKey: string;
  /** Base64 EC P-256 public key, SubjectPublicKeyInfo ("Verification key" in Play Console). */
  verificationKey: string;
}

/** A Google Cloud service account key, as the downloaded JSON file has it. */
export interface ServiceAccountKey {
  client_email: string;
  /** PKCS #8 PEM. */
  private_key: string;
  /** Where the key is exchanged for access tokens: an https URL. Defaults to Google's token endpoint. */
  token_uri?: string;
}

/** Decoding through Google's `decodeIntegrityToken` endpoint. */
export interface PlayIntegrityGoogleApi {
  /**
   * The service account of the Google Cloud project linked to the app in Play Console:
   * the key file's contents, as a string or parsed. Not needed with `getAccessToken`.
   */
  serviceAccount?: string | ServiceAccountKey;
  /**
   * Supplies an OAuth 2.0 access token with the `https://www.googleapis.com/auth/playintegrity`
   * scope, e.g. from `google-auth-library` or workload identity. Takes precedence over `serviceAccount`.
   */
  getAccessToken?: () => Promise<string>;
  /**
   * The most `decodeIntegrityToken` calls this instance makes per minute, as a whole number.
   * Attestations beyond it get `provider_unavailable` with a `Retry-After`, and Google is
   * not called. Unset by default: no limit.
   *
   * Decodes have a daily quota of their own at Google (10,000 by default), and a request
   * reaches the decode with nothing but a challenge and a key of its own making.
   * This cap bounds how fast one instance can spend the quota; it cannot tell genuine
   * apps from other callers. What keeps other callers from the quota is
   * `playIntegrity.hardwareKey` (the certificate chain is checked before the decode), a
   * rate limit per client on the `android/play-integrity` route, or `responseKeys`, which
   * decodes without calling Google.
   */
  maxDecodesPerMinute?: number;
  /** Override for tests or custom egress. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

/** What a Play Integrity verdict must show, as `evaluateIntegrityVerdict` applies it. */
export interface IntegrityVerdictPolicy {
  /** Packages the verdict may be for. */
  packageNames: string[];
  /** The value the app put in `nonce` or `requestHash`: see `playIntegrityRequestHash`. */
  requestHash: string;
  /** Accepted app signing certificate digests (SHA-256). */
  certificateDigests: Uint8Array[];
  /**
   * Accepted app recognition verdicts. `UNEVALUATED` is refused whatever this says: Play
   * then checked nothing about the app, not even its signing certificate.
   */
  appRecognition: AppRecognitionVerdict[];
  /** Any of these labels is enough. */
  deviceIntegrity: DeviceRecognitionLabel[];
  /** Require the LICENSED licensing verdict. */
  requireLicensed: boolean;
  /** When set, the Play Protect verdict must be one of these. */
  playProtect?: PlayProtectVerdict[];
  /** Accept test responses configured in Play Console. */
  allowTestResponses: boolean;
  /** Current time, Unix milliseconds. */
  nowMs: number;
  /** How old the verdict may be. */
  maxAgeMs: number;
  /** Tolerated clock difference, in milliseconds. */
  clockSkewMs: number;
}

// Every known value of each verdict, to validate configuration and filter verdicts.
export const APP_RECOGNITION_VERDICTS: readonly AppRecognitionVerdict[] = ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION', 'UNEVALUATED'];
export const DEVICE_RECOGNITION_LABELS: readonly DeviceRecognitionLabel[] = [
  'MEETS_BASIC_INTEGRITY',
  'MEETS_DEVICE_INTEGRITY',
  'MEETS_STRONG_INTEGRITY',
  'MEETS_VIRTUAL_INTEGRITY',
];
export const PLAY_PROTECT_VERDICTS: readonly PlayProtectVerdict[] = [
  'NO_ISSUES',
  'NO_DATA',
  'POSSIBLE_RISK',
  'MEDIUM_RISK',
  'HIGH_RISK',
  'UNEVALUATED',
];

/** Prefix of the hashed request binding (see `playIntegrityRequestHash`); the clients use the same one. */
const BINDING_CONTEXT = 'app-check:play-integrity:v1\n';
/** OAuth 2.0 scope that `decodeIntegrityToken` requires. */
const PLAY_INTEGRITY_SCOPE = 'https://www.googleapis.com/auth/playintegrity';
/** Google's OAuth 2.0 token endpoint, for service account keys that name none. */
const DEFAULT_TOKEN_URI = 'https://oauth2.googleapis.com/token';
/** Base of `v1/<packageName>:decodeIntegrityToken`. */
const DECODE_URL = 'https://playintegrity.googleapis.com/v1/';
/** Timeout of each call to Google. */
const FETCH_TIMEOUT_MS = 10_000;
/** How long a token exchange counts as under way: its timeout, plus a margin. */
const TOKEN_EXCHANGE_MS = FETCH_TIMEOUT_MS + 5_000;
/** Lengths A256GCM takes (RFC 7518, 5.3): a 96-bit IV and a 128-bit authentication tag. */
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
/** Access tokens are renewed this long before Google says they expire. */
const ACCESS_TOKEN_MARGIN_MS = 5 * 60 * 1000;
/** Longest integrity token accepted; anything longer is refused before any decoding. */
const MAX_TOKEN_LENGTH = 32_768;
/** rsaEncryption (PKCS #1, RFC 8017): the algorithm of the key in a service account file. */
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';

/**
 * The value an app passes as the Play Integrity `nonce` (classic request) or
 * `requestHash` (standard request): base64url (unpadded) of
 * SHA-256(`"app-check:play-integrity:v1\n" + challenge + "\n"` as UTF-8, followed by
 * the device key's SubjectPublicKeyInfo). It ties the verdict to one challenge and one
 * device key, so a verdict cannot be reused for another key.
 */
export async function playIntegrityRequestHash(challenge: string, publicKey: Uint8Array): Promise<string> {
  return base64UrlEncode(await sha256(concatBytes(utf8(`${BINDING_CONTEXT}${challenge}\n`), publicKey)));
}

/** Decodes a Play Integrity token into its verdict. */
export interface IntegrityTokenDecoder {
  /** `packageName` is the app the token is for, when known; Google's endpoint needs it. */
  decode(token: string, packageName: string | undefined): Promise<IntegrityVerdict>;
}

/**
 * Decrypts and verifies a classic Play Integrity token locally, with the response
 * keys from Play Console: a JWE (A256KW, A256GCM) wrapping a JWS (ES256). Standard
 * requests are encrypted with Google's own keys and can only be decoded by Google.
 */
export class LocalIntegrityDecoder implements IntegrityTokenDecoder {
  /** Raw AES-256 key that unwraps each token's content encryption key. */
  private readonly decryptionKey: Uint8Array;
  /** SubjectPublicKeyInfo of the key Google signs the app's tokens with. */
  private readonly verificationKey: Uint8Array;
  /** Both keys, imported once, on first use: concurrent first requests share the import. */
  private keys?: Promise<{ unwrap: CryptoKey; verify: CryptoKey }>;

  constructor(keys: PlayIntegrityResponseKeys) {
    if (keys === null || typeof keys !== 'object' || Array.isArray(keys)) {
      throw new AppCheckError('misconfigured', 'playIntegrity.responseKeys must be an object');
    }
    let decryptionKey: Uint8Array | undefined;
    let verificationKey: Uint8Array | undefined;
    try {
      decryptionKey = base64Decode(keys.decryptionKey);
      verificationKey = pemToDer(keys.verificationKey);
    } catch {
      // reported below
    }
    if (!decryptionKey || decryptionKey.length !== 32) {
      throw new AppCheckError('misconfigured', 'playIntegrity.responseKeys.decryptionKey must be a base64 AES-256 key');
    }
    const invalidVerificationKey = (cause?: unknown) =>
      new AppCheckError('misconfigured', 'playIntegrity.responseKeys.verificationKey must be a base64 EC P-256 public key', { cause });
    if (!verificationKey) throw invalidVerificationKey();
    try {
      checkP256PublicKey(verificationKey);
    } catch (error) {
      throw invalidVerificationKey(error);
    }
    this.decryptionKey = decryptionKey;
    this.verificationKey = verificationKey;
  }

  /** Imports both keys. A verification key that passed the constructor's checks and still cannot be imported is `misconfigured`. */
  private async importKeys(): Promise<{ unwrap: CryptoKey; verify: CryptoKey }> {
    let verify: CryptoKey;
    try {
      verify = await importEcPublicKey(this.verificationKey, 'P-256');
    } catch (error) {
      throw new AppCheckError('misconfigured', 'playIntegrity.responseKeys.verificationKey is not an EC P-256 public key', {
        cause: error,
      });
    }
    const unwrap = await crypto.subtle.importKey('raw', src(this.decryptionKey), 'AES-KW', false, ['unwrapKey']);
    return { unwrap, verify };
  }

  async decode(token: string): Promise<IntegrityVerdict> {
    const keys = await (this.keys ??= this.importKeys());
    const rejected = (reason: string) => new AppCheckError('attestation_rejected', `integrity token ${reason}`);
    // JWE compact serialization, each part base64url:
    // protected header . encrypted content key . IV . ciphertext . authentication tag
    const parts = token.length <= MAX_TOKEN_LENGTH ? token.trim().split('.') : [];
    if (parts.length !== 5) throw rejected('is not a JWE');

    let jws: string;
    try {
      const header = JSON.parse(utf8Decode(base64Decode(parts[0])));
      // `crit` names extensions the recipient must understand (RFC 7516, 4.1.13): none are.
      if (header?.alg !== 'A256KW' || header?.enc !== 'A256GCM' || header?.zip !== undefined || header?.crit !== undefined) {
        throw new Error('header');
      }
      const iv = base64Decode(parts[2]);
      const tag = base64Decode(parts[4]);
      if (iv.length !== GCM_IV_BYTES || tag.length !== GCM_TAG_BYTES) throw new Error('lengths');
      const contentKey = await crypto.subtle.unwrapKey(
        'raw',
        src(base64Decode(parts[1])),
        keys.unwrap,
        'AES-KW',
        'AES-GCM',
        false,
        ['decrypt'],
      );
      const plaintext = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: src(iv),
          // The protected header, exactly as transmitted, is the additional authenticated data.
          additionalData: src(utf8(parts[0])),
          tagLength: 128,
        },
        contentKey,
        src(concatBytes(base64Decode(parts[3]), tag)),
      );
      jws = utf8Decode(new Uint8Array(plaintext));
    } catch {
      throw rejected('could not be decrypted with the configured decryption key');
    }

    // JWS compact serialization: header . payload . signature, each base64url. An ES256
    // signature is the raw r||s pair, and covers the first two parts as transmitted.
    const signed = jws.split('.');
    if (signed.length !== 3) throw rejected('does not contain a JWS');
    let payload: unknown;
    try {
      const header = JSON.parse(utf8Decode(base64Decode(signed[0])));
      if (header?.alg !== 'ES256') throw new Error('alg');
      const valid = await verifyEcdsa(keys.verify, 'SHA-256', base64Decode(signed[2]), utf8(`${signed[0]}.${signed[1]}`));
      if (!valid) throw new Error('signature');
      payload = JSON.parse(utf8Decode(base64Decode(signed[1])));
    } catch {
      throw rejected('signature does not verify with the configured verification key');
    }
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) throw rejected('payload is not an object');
    return payload as IntegrityVerdict;
  }
}

/**
 * Decodes tokens through Google's `decodeIntegrityToken` endpoint, which works for
 * both classic and standard requests. Each call counts against the app's daily
 * Play Integrity quota.
 */
export class GoogleIntegrityDecoder implements IntegrityTokenDecoder {
  private readonly fetch: typeof fetch;
  /** Set unless `getAccessToken` supplies the access tokens. */
  private readonly serviceAccount?: ServiceAccountKey;
  /** The access token last obtained with the service account, and when to renew it (Unix ms). */
  private accessToken?: { value: string; renewAt: number };
  /**
   * A token exchange under way, which concurrent requests wait for: when it started, and
   * its outcome. It stops counting once `startedAt` is too far back, and nobody waits for
   * it longer than that, so an exchange that never settles blocks no later request.
   */
  private pendingToken?: { startedAt: number; token: Promise<string> };
  /** The service account's private key, imported once. */
  private signingKey?: CryptoKey;
  /** With `maxDecodesPerMinute`: the decodes that may still be made, and when that was last brought up to date (Unix ms). */
  private budget?: { decodes: number; at: number };

  constructor(
    private readonly options: PlayIntegrityGoogleApi,
    private readonly now: () => number,
  ) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new AppCheckError('misconfigured', 'playIntegrity.googleApi must be an object');
    }
    for (const name of ['fetch', 'getAccessToken'] as const) {
      const value: unknown = options[name];
      if (value !== undefined && value !== null && typeof value !== 'function') {
        throw new AppCheckError('misconfigured', `playIntegrity.googleApi.${name} must be a function`);
      }
    }
    this.fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    const limit = options.maxDecodesPerMinute;
    if (limit !== undefined && !(Number.isSafeInteger(limit) && limit >= 1)) {
      throw new AppCheckError('misconfigured', 'playIntegrity.googleApi.maxDecodesPerMinute must be a whole number, at least 1');
    }
    if (!options.getAccessToken) {
      this.serviceAccount = parseServiceAccount(options.serviceAccount);
    }
  }

  async decode(token: string, packageName: string | undefined): Promise<IntegrityVerdict> {
    if (!packageName) {
      throw new AppCheckError('invalid_request', 'packageName is required when several packages are configured');
    }
    if (token.length > MAX_TOKEN_LENGTH) throw new AppCheckError('attestation_rejected', 'integrity token is too long');
    this.spendDecode();
    const url = `${DECODE_URL}${encodeURIComponent(packageName)}:decodeIntegrityToken`;
    for (let attempt = 0; ; attempt++) {
      const { value, cached } = await this.currentAccessToken();
      const response = await this.call(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${value}`, 'content-type': 'application/json' },
        body: JSON.stringify({ integrityToken: token.trim() }),
      });
      // A cached access token may have been revoked early: fetch a new one once.
      if (response.status === 401 && cached && attempt === 0) {
        this.accessToken = undefined;
        continue;
      }
      const body = await response.json().catch(() => undefined);
      if (response.ok) {
        const payload = (body as { tokenPayloadExternal?: unknown } | undefined)?.tokenPayloadExternal;
        if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
          throw new AppCheckError('provider_unavailable', 'Play Integrity answered without a token payload');
        }
        return payload as IntegrityVerdict;
      }
      throw googleError(response, body, 'decodeIntegrityToken');
    }
  }

  /**
   * Takes one decode from the `maxDecodesPerMinute` budget, or throws `provider_unavailable`
   * saying when the next one is due. The budget refills evenly, `maxDecodesPerMinute` a
   * minute, and never holds more than that many.
   */
  private spendDecode(): void {
    const limit = this.options.maxDecodesPerMinute;
    if (limit === undefined) return;
    const now = this.now();
    const budget = (this.budget ??= { decodes: limit, at: now });
    budget.decodes = Math.min(limit, budget.decodes + (Math.max(0, now - budget.at) * limit) / 60_000);
    budget.at = now;
    if (budget.decodes < 1) {
      throw new AppCheckError('provider_unavailable', 'maxDecodesPerMinute is reached; decodeIntegrityToken was not called', {
        retryAfterSeconds: Math.max(1, Math.ceil(((1 - budget.decodes) * 60) / limit)),
      });
    }
    budget.decodes -= 1;
  }

  /** An access token, and whether it came from the cache (a rejected cached token is worth one retry). */
  private async currentAccessToken(): Promise<{ value: string; cached: boolean }> {
    if (this.options.getAccessToken) {
      let value: string;
      try {
        value = await this.options.getAccessToken();
      } catch (error) {
        throw new AppCheckError('provider_unavailable', 'playIntegrity.googleApi.getAccessToken failed', { cause: error });
      }
      return { value, cached: false };
    }
    const now = this.now();
    if (this.accessToken && this.accessToken.renewAt > now) return { value: this.accessToken.value, cached: true };
    // Concurrent requests share one token exchange.
    let pending = this.pendingToken && now - this.pendingToken.startedAt < TOKEN_EXCHANGE_MS ? this.pendingToken : undefined;
    if (!pending) {
      const started = { startedAt: now, token: this.exchangeServiceAccountToken() };
      // Only its own entry: a later exchange may have taken the place of one that hung.
      const clear = () => {
        if (this.pendingToken === started) this.pendingToken = undefined;
      };
      started.token.then(clear, clear);
      this.pendingToken = pending = started;
    }
    const settled = await settleWithin(pending.token, TOKEN_EXCHANGE_MS - (now - pending.startedAt));
    if (!settled) throw new AppCheckError('provider_unavailable', 'the service account token exchange did not finish');
    return { value: settled.value, cached: false };
  }

  /** OAuth 2.0 JWT bearer grant (RFC 7523) with the service account's key. */
  private async exchangeServiceAccountToken(): Promise<string> {
    const account = this.serviceAccount!;
    if (!this.signingKey) {
      try {
        this.signingKey = await crypto.subtle.importKey(
          'pkcs8',
          src(pemToDer(account.private_key)),
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
          false,
          ['sign'],
        );
      } catch (error) {
        throw new AppCheckError('misconfigured', 'playIntegrity.googleApi.serviceAccount.private_key is not an RSA PKCS #8 key', {
          cause: error,
        });
      }
    }
    const tokenUri = account.token_uri ?? DEFAULT_TOKEN_URI;
    const issuedAt = Math.floor(this.now() / 1000);
    const header = base64UrlEncode(utf8(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
    const claims = base64UrlEncode(
      utf8(
        JSON.stringify({
          iss: account.client_email,
          scope: PLAY_INTEGRITY_SCOPE,
          aud: tokenUri,
          iat: issuedAt,
          exp: issuedAt + 3600, // Google accepts assertions valid for at most an hour
        }),
      ),
    );
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', this.signingKey, src(utf8(`${header}.${claims}`)));
    const response = await this.call(tokenUri, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: `${header}.${claims}.${base64UrlEncode(new Uint8Array(signature))}`,
      }).toString(),
    });
    const body = (await response.json().catch(() => undefined)) as { access_token?: unknown; expires_in?: unknown } | undefined;
    if (!response.ok) throw googleError(response, body, 'service account token exchange');
    if (typeof body?.access_token !== 'string') {
      throw new AppCheckError('provider_unavailable', 'Google answered the token exchange without an access token');
    }
    const lifetimeMs = (typeof body.expires_in === 'number' ? body.expires_in : 3600) * 1000;
    this.accessToken = { value: body.access_token, renewAt: this.now() + Math.max(0, lifetimeMs - ACCESS_TOKEN_MARGIN_MS) };
    return body.access_token;
  }

  /** `fetch` with a timeout; a request that gets no answer becomes `provider_unavailable`. */
  private async call(url: string, init: RequestInit): Promise<Response> {
    try {
      return await this.fetch(url, { ...init, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    } catch (error) {
      throw new AppCheckError('provider_unavailable', `could not reach ${new URL(url).host}`, { cause: error });
    }
  }
}

/** The service account key, given as the key file's JSON text or already parsed; `misconfigured` without one. */
function parseServiceAccount(value: string | ServiceAccountKey | undefined): ServiceAccountKey {
  let account: unknown = value;
  if (typeof value === 'string') {
    try {
      account = JSON.parse(value);
    } catch {
      account = undefined;
    }
  }
  const candidate = account as Partial<ServiceAccountKey> | null | undefined;
  if (
    !candidate ||
    typeof candidate.client_email !== 'string' ||
    candidate.client_email === '' ||
    typeof candidate.private_key !== 'string'
  ) {
    throw new AppCheckError(
      'misconfigured',
      'playIntegrity.googleApi needs serviceAccount (the key file JSON, with client_email and private_key) or getAccessToken',
    );
  }
  try {
    checkRsaPrivateKey(pemToDer(candidate.private_key));
  } catch (error) {
    throw new AppCheckError('misconfigured', 'playIntegrity.googleApi.serviceAccount.private_key is not an RSA PKCS #8 key', {
      cause: error,
    });
  }
  // The signed assertion that buys access tokens goes there: never in the clear, and to a URL
  // `fetch` takes, so a bad one is reported here and not by the first attestation.
  const tokenUri: unknown = candidate.token_uri ?? undefined;
  if (tokenUri !== undefined && !(typeof tokenUri === 'string' && URL.parse(tokenUri)?.protocol === 'https:')) {
    throw new AppCheckError('misconfigured', 'playIntegrity.googleApi.serviceAccount.token_uri must be an https URL');
  }
  return { client_email: candidate.client_email, private_key: candidate.private_key, token_uri: tokenUri };
}

/**
 * Throws unless `der` is the SubjectPublicKeyInfo of a P-256 key. An uncompressed point
 * must lie on the curve; a compressed one (33 octets) is left to the key import.
 */
function checkP256PublicKey(der: Uint8Array): void {
  const [algorithm] = derChildren(expectTag(parseDer(der), TAG.SEQUENCE, 'SubjectPublicKeyInfo').value);
  checkP256Algorithm(algorithm);
  const point = ecPointFromSpki(der);
  const compressed = point.length === 33 && (point[0] === 0x02 || point[0] === 0x03);
  if (!compressed) checkP256Point(point);
}

/**
 * Throws unless `der` has the shape of a PKCS #8 PrivateKeyInfo (RFC 5208) holding an RSA
 * key: `SEQUENCE { version, AlgorithmIdentifier { rsaEncryption }, privateKey OCTET STRING }`.
 */
function checkRsaPrivateKey(der: Uint8Array): void {
  const [version, algorithm, key] = derChildren(expectTag(parseDer(der), TAG.SEQUENCE, 'PrivateKeyInfo').value);
  expectTag(version, TAG.INTEGER, 'version');
  const [type] = derChildren(expectTag(algorithm, TAG.SEQUENCE, 'AlgorithmIdentifier').value);
  if (decodeOid(expectTag(type, TAG.OID, 'algorithm').value) !== OID_RSA_ENCRYPTION) throw new Error('not an RSA key');
  expectTag(key, TAG.OCTET_STRING, 'privateKey');
}

/** Maps a failed Google API response to the error this library reports for it. */
function googleError(response: Response, body: unknown, operation: string): AppCheckError {
  const detail = (body as { error?: { message?: unknown; status?: unknown } } | undefined)?.error;
  const message = `${operation} failed with HTTP ${response.status}${typeof detail?.message === 'string' ? `: ${detail.message}` : ''}`;
  if (response.status === 429 || response.status >= 500) {
    const retryAfter = Number(response.headers.get('retry-after'));
    return new AppCheckError('provider_unavailable', message, {
      retryAfterSeconds: Number.isInteger(retryAfter) && retryAfter > 0 ? retryAfter : response.status === 429 ? 60 : undefined,
    });
  }
  // The token itself is bad: forged, truncated, or for another app.
  if (response.status === 400 && operation === 'decodeIntegrityToken') return new AppCheckError('attestation_rejected', message);
  // Credentials, API not enabled, project not linked in Play Console, unknown package.
  return new AppCheckError('misconfigured', message);
}

/**
 * Why a Play Integrity verdict does not meet the policy, or `undefined` when it does.
 * On success, `verdict.requestDetails.requestPackageName` is the accepted package.
 */
export function evaluateIntegrityVerdict(verdict: IntegrityVerdict, policy: IntegrityVerdictPolicy): string | undefined {
  const request = verdict.requestDetails;
  if (!request || typeof request !== 'object') return 'verdict has no requestDetails';
  const packageName = request.requestPackageName;
  if (typeof packageName !== 'string' || !policy.packageNames.includes(packageName)) {
    return `verdict is for package ${String(packageName)}, which is not configured`;
  }

  // The nonce or request hash binds the verdict to this challenge and this device key.
  const expected = base64Decode(policy.requestHash);
  const bound = [request.nonce, request.requestHash].some((value) => {
    if (typeof value !== 'string') return false;
    try {
      return equalBytes(base64Decode(value), expected);
    } catch {
      return false;
    }
  });
  if (!bound) return 'verdict was requested for another challenge or device key';

  const timestamp = Number(request.timestampMillis);
  if (!Number.isFinite(timestamp)) return 'verdict has no timestamp';
  if (timestamp > policy.nowMs + policy.clockSkewMs) return 'verdict timestamp is in the future';
  if (policy.nowMs - timestamp > policy.maxAgeMs + policy.clockSkewMs) return 'verdict is too old';

  if (verdict.testingDetails?.isTestingResponse === true && !policy.allowTestResponses) {
    return 'verdict is a Play Console test response';
  }

  const app = verdict.appIntegrity;
  const recognition = app?.appRecognitionVerdict ?? 'UNEVALUATED';
  if (recognition === 'UNEVALUATED' || !policy.appRecognition.includes(recognition)) {
    return `app recognition verdict ${recognition} is not accepted`;
  }
  if (app?.packageName !== packageName) return 'appIntegrity names another package';
  const digests = (Array.isArray(app.certificateSha256Digest) ? app.certificateSha256Digest : []).flatMap((digest) => {
    try {
      return [base64Decode(String(digest))];
    } catch {
      return [];
    }
  });
  if (!digests.some((digest) => policy.certificateDigests.some((accepted) => equalBytes(digest, accepted)))) {
    return 'app signing certificate is not accepted';
  }

  const labels = deviceLabels(verdict);
  if (!policy.deviceIntegrity.some((label) => labels.includes(label))) {
    return `device integrity ${labels.length ? labels.join(', ') : 'has no labels'}, which is not accepted`;
  }

  const licensing = verdict.accountDetails?.appLicensingVerdict ?? 'UNEVALUATED';
  if (policy.requireLicensed && licensing !== 'LICENSED') return `app licensing verdict ${licensing} is not accepted`;

  if (policy.playProtect) {
    const protect = verdict.environmentDetails?.playProtectVerdict;
    if (protect === undefined) return 'verdict has no Play Protect verdict (turn it on in Play Console)';
    if (!policy.playProtect.includes(protect)) return `Play Protect verdict ${protect} is not accepted`;
  }
  return undefined;
}

/** The device recognition labels of a verdict; never anything but known labels. */
export function deviceLabels(verdict: IntegrityVerdict): DeviceRecognitionLabel[] {
  const labels = verdict.deviceIntegrity?.deviceRecognitionVerdict;
  return Array.isArray(labels) ? labels.filter((label) => DEVICE_RECOGNITION_LABELS.includes(label)) : [];
}
