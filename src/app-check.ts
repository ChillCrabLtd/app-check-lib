// The service `createAppCheck` returns. Devices exchange an attestation (once per key) or
// a signature by their registered key (on each refresh) for a short-lived token; API
// requests then carry the token and a request proof, verified by signature checks alone
// (plus one store write per request with `oneTimeProofs`).

import {
  BOOT_STATES,
  anySerialRevoked,
  evaluateKeyDescription,
  verifyKeyAttestation,
  type KeyAttestationResult,
  type KeyDescription,
  type VerifiedBootState,
} from './android/key-attestation';
import {
  APP_RECOGNITION_VERDICTS,
  DEVICE_RECOGNITION_LABELS,
  GoogleIntegrityDecoder,
  LocalIntegrityDecoder,
  PLAY_PROTECT_VERDICTS,
  deviceLabels,
  evaluateIntegrityVerdict,
  playIntegrityRequestHash,
  type AppRecognitionVerdict,
  type DeviceRecognitionLabel,
  type IntegrityTokenDecoder,
  type IntegrityVerdict,
  type PlayProtectVerdict,
} from './android/play-integrity';
import { RevocationList, type RevocationSnapshot } from './android/revocation';
import { GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM } from './android/roots';
import { verifyAssertion } from './ios/assertion';
import { AttestationError, verifyAttestation } from './ios/attestation';
import { APPLE_APP_ATTEST_ROOT_CA_PEM } from './ios/root-ca';
import { ChallengeService, type VerifiedChallenge } from './challenge';
import type {
  AndroidAttestationContext,
  AndroidConfig,
  AppCheckConfig,
  AppCheckEvent,
  AppCheckHttpResult,
  AppCheckRoute,
  ChallengeResponse,
  ExchangeResponse,
  IosAttestationContext,
  IosConfig,
  KeyAttestationConfig,
  PlayIntegrityConfig,
  PlayIntegrityHardwareKeyConfig,
} from './config';
import { AppCheckError, isAppCheckError } from './errors';
import { canonicalProofHost, verifyProof, type ProofInput } from './proof';
import type { AppCheckStore } from './store';
import { TokenService, type Platform, type TokenSubject, type VerifiedAppToken } from './token';
import { EcTokenKeys, HmacTokenKeys } from './token-keys';
import { base64Decode, base64UrlEncode, equalBytes, pemToDer, utf8, utf8Decode } from './util/bytes';
import { readBytes } from './util/body';
import { HmacKeyRing, importEcPublicKey, sha256, verifyEcdsa } from './util/crypto';
import { ecdsaDerToRaw } from './util/der';
import { checkP256Point } from './util/p256';
import { ecPointFromSpki, parseCertificate, type Certificate } from './util/x509';

const DAY_SECONDS = 86_400;
/** Shortest accepted secret or debug token, in characters. */
const MIN_SECRET_LENGTH = 32;
/** Largest exchange request body `handleRequest` reads. */
const MAX_BODY_BYTES = 64 * 1024;
const MAX_DEBUG_TOKEN_LENGTH = 256;
/**
 * Length caps on exchange fields, in characters: well above what a genuine client sends,
 * so oversized input is refused before any decoding. The exchanges apply them themselves,
 * so a caller of `attestIos` and the like is bounded just as one going through `handle`.
 */
const MAX_FIELD_LENGTH = {
  keyId: 128,
  challenge: 128,
  attestation: 32_768,
  assertion: 4096,
  integrityToken: 32_768,
  publicKey: 1024,
  signature: 256,
  certificate: 8192,
  packageName: 256,
} as const;
/** Default cap on a body read to check a request proof's digest. */
const DEFAULT_MAX_PROOF_BODY_BYTES = 8 * 1024 * 1024;
/** How old an Android attestation status list may get before exchanges report it. */
const REVOCATION_STALE_WARNING_MS = 3 * DAY_SECONDS * 1000;
/** Every exchange route, as `fetch` matches them against the request path. */
const ROUTES: readonly AppCheckRoute[] = [
  'challenge',
  'ios/attest',
  'ios/assert',
  'android/play-integrity',
  'android/key-attestation',
  'android/assert',
  'debug',
];
/** Exchange responses carry challenges and tokens, which no cache may keep. */
const RESPONSE_HEADERS = { 'cache-control': 'no-store' };
/**
 * A bundle ID or package name: ASCII letters, digits, `.`, `_` and `-`. Bounded, with the
 * issuer, so that every token stays within the length `verifyToken` accepts.
 */
const APP_IDENTIFIER_PATTERN = /^[A-Za-z0-9._-]{1,255}$/;
/** Printable ASCII without `"` and `\`, which JSON would escape: 1 to 256 characters. */
const ISSUER_PATTERN = /^[\x20\x21\x23-\x5b\x5d-\x7e]{1,256}$/;
/** A host name or bracketed IPv6 address, with an optional port (1 to 65535, no leading zero), in canonical form. */
const HOST_PATTERN = /^(\[[0-9a-f:.]+\]|[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*)(:([1-9]\d{0,4}))?$/;

export interface IosAttestInput {
  /** Key identifier from `DCAppAttestService.generateKey()` (base64). */
  keyId: string;
  /** A challenge from `createChallenge`; the app passes its SHA-256 to `attestKey` as client data. */
  challenge: string;
  /** Attestation object from `attestKey`, base64-encoded. */
  attestation: string;
}

export interface IosAssertInput {
  /** The identifier of an attested key, base64, as sent to `attestIos`. */
  keyId: string;
  /** A challenge from `createChallenge`; the app passes its SHA-256 to `generateAssertion` as client data. */
  challenge: string;
  /** Assertion object from `generateAssertion`, base64-encoded. */
  assertion: string;
}

export interface AndroidPlayIntegrityInput {
  /** A challenge from `createChallenge`. */
  challenge: string;
  /**
   * A Play Integrity token whose `nonce` (classic request) or `requestHash` (standard
   * request) is `playIntegrityRequestHash(challenge, publicKey)`.
   */
  integrityToken: string;
  /** The device key: SubjectPublicKeyInfo of a P-256 Keystore key (`publicKey.encoded`), base64. */
  publicKey: string;
  /** SHA256withECDSA signature of the challenge's UTF-8 bytes by the device key, base64. */
  signature: string;
  /**
   * Required with `android.playIntegrity.hardwareKey`, otherwise ignored once its size is
   * checked: the certificate chain of the device key, generated with the challenge as its
   * attestation challenge, leaf first, each base64 DER.
   */
  certificateChain?: string[];
  /** Which of the configured packages the app is. Required with `googleApi` when several are configured. */
  packageName?: string;
}

export interface AndroidKeyAttestationInput {
  /** A challenge from `createChallenge`. */
  challenge: string;
  /**
   * The certificate chain of a Keystore key generated with the challenge as its
   * attestation challenge (`KeyStore.getCertificateChain`), leaf first, each base64 DER.
   * The attested key becomes the device key.
   */
  certificateChain: string[];
  /** SHA256withECDSA signature of the challenge's UTF-8 bytes by the attested key, base64. */
  signature: string;
  /** Optional: restrict the attestation to this one of the configured packages. */
  packageName?: string;
}

export interface AndroidAssertInput {
  /** The `keyId` returned by `android/play-integrity` or `android/key-attestation`. */
  keyId: string;
  /** A challenge from `createChallenge`. */
  challenge: string;
  /** SHA256withECDSA signature of the challenge's UTF-8 bytes, base64-encoded. */
  signature: string;
}

export interface DebugExchangeInput {
  /** One of the server's configured `debugTokens`. */
  debugToken: string;
  /** The platform the debug build runs on; decides which configured app the token names. */
  platform: Platform;
}

export interface VerifyRequestOptions {
  /** Header carrying the token. Default `X-App-Check`. */
  header?: string;
  /**
   * The host the client sent the request to, when `request.url` does not have it (behind
   * a proxy that rewrites `Host`). Default: the host of `request.url`. Ignored with `proofHosts`.
   */
  host?: string;
  /**
   * Require a request proof signed by the token's device key. Default true; with
   * `false` a copied token works on its own until it expires. Debug tokens are exempt.
   */
  requireProof?: boolean;
  /** Header carrying the proof. Default `X-App-Check-Proof`. */
  proofHeader?: string;
  /** Compare the signed body digest with the actual body. Default true. */
  verifyBody?: boolean;
  /**
   * Largest body read to compare with the signed digest; larger ones get 413
   * `payload_too_large`. Default 8 MiB. Routes taking bigger uploads should set
   * `verifyBody: false` and hash the stream themselves.
   */
  maxBodyBytes?: number;
}

/** What `check` verifies: the token, and the request its proof must match. */
export interface CheckInput extends ProofInput {
  /** The `X-App-Check` header. */
  token: string | null | undefined;
}

/** Options of `check`. */
export interface CheckOptions {
  /** Overrides the configured `enforce` for this call. */
  enforce?: boolean;
}

/** Options of `checkRequest`: those of `verifyRequest`, and `enforce`. */
export interface CheckRequestOptions extends VerifyRequestOptions, CheckOptions {}

/**
 * The outcome of `check` or `checkRequest`. Unverified only in log-only mode (`enforce`
 * false), and then without a caller: nothing about the request is established, not even
 * the device a valid token names when the proof failed, so rate limits and anything
 * granted must not key on it.
 */
export type RequestCheckResult = { verified: true; caller: VerifiedAppToken } | { verified: false; error: AppCheckError };

/**
 * The service `createAppCheck` returns: the exchanges that turn an attestation or a device
 * key signature into a token, the checks API requests go through, and HTTP adapters.
 */
export interface AppCheck {
  /** Issues a short-lived challenge. Stateless: no storage operation. */
  createChallenge(): Promise<ChallengeResponse>;
  /** Registers a new App Attest key and returns a token. Verified offline; never calls Apple. */
  attestIos(input: IosAttestInput): Promise<ExchangeResponse>;
  /** Exchanges an assertion from a registered App Attest key for a token. */
  assertIos(input: IosAssertInput): Promise<ExchangeResponse>;
  /**
   * Registers a Keystore key vouched for by a Play Integrity verdict and returns a token.
   * Decoded locally or by Google, depending on `android.playIntegrity`.
   */
  attestAndroidPlayIntegrity(input: AndroidPlayIntegrityInput): Promise<ExchangeResponse>;
  /** Registers a hardware-attested Keystore key and returns a token. Verified offline. */
  attestAndroidKeyAttestation(input: AndroidKeyAttestationInput): Promise<ExchangeResponse>;
  /** Exchanges a signature from a registered Keystore key for a token, whichever way it was attested. */
  assertAndroid(input: AndroidAssertInput): Promise<ExchangeResponse>;
  /**
   * Exchanges a debug secret for a token, with no attestation. For simulators,
   * emulators and CI; only works when `debugTokens` is configured.
   */
  exchangeDebugToken(input: DebugExchangeInput): Promise<ExchangeResponse>;
  /** Verifies an app check token. One signature check, no I/O; throws `AppCheckError` when invalid. */
  verifyToken(token: string | null | undefined): Promise<VerifiedAppToken>;
  /**
   * Verifies that a request was signed by the device key a token is bound to, so a
   * token lifted from a device can't be used elsewhere. One signature check, and no I/O
   * unless `oneTimeProofs` is on. Debug tokens have no device key and pass without a proof.
   */
  verifyProof(token: VerifiedAppToken, input: ProofInput): Promise<void>;
  /**
   * Verifies the token and, unless `requireProof` is false, the request proof of a Web `Request`,
   * whose `Authorization` header it signs.
   */
  verifyRequest(request: Request, options?: VerifyRequestOptions): Promise<VerifiedAppToken>;
  /**
   * Checks an API request, for any framework: `verifyToken`, then `verifyProof`, under the
   * `enforce` mode, reporting the outcome through `onEvent`. When enforcing, a failure is
   * thrown as those two throw it; in log-only mode it resolves unverified instead.
   */
  check(input: CheckInput, options?: CheckOptions): Promise<RequestCheckResult>;
  /** `check` for a Web `Request`, checked as `verifyRequest` does; the body stays readable either way. */
  checkRequest(request: Request, options?: CheckRequestOptions): Promise<RequestCheckResult>;
  /** Framework-neutral entry point: route name plus parsed JSON body in, status and JSON body out. */
  handle(route: string, body: unknown): Promise<AppCheckHttpResult>;
  /** Like `handle`, for a Web `Request` whose route the caller already matched. */
  handleRequest(route: string, request: Request): Promise<Response>;
  /** Web-standard handler serving all exchange routes under `basePath` (or matched by path suffix). */
  fetch(request: Request, options?: { basePath?: string }): Promise<Response>;
  /** Maps any thrown value to the HTTP error this library would send for it. */
  errorResult(error: unknown): AppCheckHttpResult;
}

/**
 * What the store keeps for an App Attest key, as JSON under `ios:<keyId>` (base64url).
 * The short field names are part of the stored format.
 */
interface IosKeyRecord {
  /** SubjectPublicKeyInfo, base64url. */
  pk: string;
  /** Last accepted assertion counter. */
  c: number;
  /** Attested at, unix seconds. */
  at: number;
  /** The App ID the key was attested for. */
  app: string;
  /** Set for a development-environment key. */
  dev?: 1;
  /** Launch validation category at attestation, when the OS reported one. */
  vc?: number;
}

/**
 * What the store keeps for an Android device key, as JSON under `android:<keyId>`, the keyId
 * being the base64url SHA-256 of the key. Besides the key, it holds what the policy checked
 * at attestation, to re-check at each refresh. The short field names are part of the stored format.
 */
interface AndroidKeyRecord {
  /** SubjectPublicKeyInfo, base64url. */
  pk: string;
  /** Attested at, unix seconds. */
  at: number;
  /** The package the key was attested for. */
  app: string;
  /** How the key was registered: `pi` for Play Integrity, absent for key attestation. */
  m?: 'pi';
  /** SHA-256 digests of the app's signing certificates as attested, base64url. */
  sig?: string[];
  /** Verified boot state at attestation. */
  boot?: VerifiedBootState;
  /** Set when the key is held in StrongBox. */
  sb?: 1;
  /** `verifiedBootKey` of a self-signed OS, base64url. */
  bk?: string;
  /** Serial numbers (hex) of the attestation chain, to re-check against revocations. */
  rv?: string[];
  /** Set when the attestation key came from Remote Key Provisioning. */
  rkp?: 1;
  /** Play Integrity: set when the key's certificate chain was verified too (`hardwareKey`). */
  hw?: 1;
  /** Attested OS patch level, YYYYMM. */
  pl?: number;
  /** Play Integrity: device recognition labels. */
  dv?: DeviceRecognitionLabel[];
  /** Play Integrity: app recognition verdict. */
  ar?: AppRecognitionVerdict;
  /** Play Integrity: set when the app was reported as licensed. */
  lic?: 1;
  /** Play Integrity: Play Protect verdict, when reported. */
  pp?: PlayProtectVerdict;
}

// The configuration, validated and with defaults applied (see config.ts for each option).

interface ResolvedIos {
  /** `<teamId>.<bundleId>` for each bundle ID. */
  appIds: string[];
  allowDevelopment: boolean;
  keyTtlSeconds: number;
  reattestAfterSeconds?: number;
  allowedValidationCategories?: number[];
  root: Certificate;
  check?: (attestation: IosAttestationContext) => boolean | Promise<boolean>;
}

interface ResolvedPlayIntegrity {
  decoder: IntegrityTokenDecoder;
  /** Google's endpoint needs to know the package before decoding. */
  needsPackageName: boolean;
  appRecognition: AppRecognitionVerdict[];
  deviceIntegrity: DeviceRecognitionLabel[];
  requireLicensed: boolean;
  playProtect?: PlayProtectVerdict[];
  allowTestResponses: boolean;
  reattestAfterSeconds: number;
  check?: (verdict: IntegrityVerdict, context: { packageName: string }) => boolean | Promise<boolean>;
  hardwareKey?: ResolvedHardwareKey;
}

interface ResolvedHardwareKey {
  roots: Certificate[];
  bootStates: VerifiedBootState[];
  selfSignedBootKeys: Uint8Array[];
  /** The same keys, base64url, to compare with the ones stored in key records. */
  acceptedBootKeys: Set<string>;
  requireStrongBox: boolean;
  requireRemoteProvisioning: boolean;
  revocation?: RevocationList;
}

interface ResolvedAndroid {
  packageNames: string[];
  /** Accepted app signing certificate digests (SHA-256). */
  certificateDigests: Uint8Array[];
  /** The same digests, base64url, to compare with the ones stored in key records. */
  acceptedDigests: Set<string>;
  /** Exactly one of `playIntegrity` and `keyAttestation` is set. */
  playIntegrity?: ResolvedPlayIntegrity;
  keyAttestation?: ResolvedKeyAttestation;
}

interface ResolvedKeyAttestation {
  roots: Certificate[];
  bootStates: VerifiedBootState[];
  selfSignedBootKeys: Uint8Array[];
  /** The same keys, base64url, to compare with the ones stored in key records. */
  acceptedBootKeys: Set<string>;
  requireStrongBox: boolean;
  requireRemoteProvisioning: boolean;
  minPatchLevel?: number;
  reattestAfterSeconds: number;
  /** Absent with `revocationList: false`. */
  revocation?: RevocationList;
  check?: (description: KeyDescription, context: AndroidAttestationContext) => boolean | Promise<boolean>;
}

/** Creates the app check service. Throws `misconfigured` when the configuration is invalid. */
export function createAppCheck(config: AppCheckConfig): AppCheck {
  return new AppCheckService(config);
}

/** Implements `AppCheck`. The constructor validates the whole configuration up front. */
class AppCheckService implements AppCheck {
  private readonly store?: AppCheckStore;
  /** Absent on a service that only verifies ES256 tokens and has no `secret`. */
  private readonly challenges?: ChallengeService;
  private readonly tokens: TokenService;
  private readonly ios?: ResolvedIos;
  private readonly android?: ResolvedAndroid;
  private readonly debugTokens: string[];
  /** SHA-256 of each debug token, computed on first use. */
  private debugDigests?: Uint8Array[];
  private readonly tokenTtlSeconds: number;
  private readonly challengeTtlSeconds: number;
  private readonly clockSkewSeconds: number;
  private readonly proofMaxAgeSeconds: number;
  private readonly proofHosts?: readonly string[];
  private readonly oneTimeChallenges: boolean;
  private readonly oneTimeProofs: boolean;
  private readonly exposeErrorDetails: boolean;
  /** False in log-only mode. */
  private readonly enforce: boolean;
  private readonly onEvent?: (event: AppCheckEvent) => void;
  private readonly now: () => number;

  constructor(config: AppCheckConfig) {
    section(config, 'the configuration');
    const secrets = (Array.isArray(config.secret) ? config.secret : [config.secret]).filter(
      (secret): secret is string => secret !== undefined && secret !== '',
    );
    if (secrets.some((secret) => typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH)) {
      throw new AppCheckError('misconfigured', `secret must be at least ${MIN_SECRET_LENGTH} characters`);
    }
    const tokenKeys = config.tokenKeys === undefined ? undefined : new EcTokenKeys(config.tokenKeys);
    // Challenges are always HMACs; tokens too unless tokenKeys is set.
    if (secrets.length === 0 && (!tokenKeys || config.ios || config.android)) {
      throw new AppCheckError('misconfigured', 'secret is required');
    }
    if (tokenKeys && !tokenKeys.canSign && (config.ios || config.android)) {
      throw new AppCheckError('misconfigured', 'tokenKeys.privateKey is required to issue tokens for ios or android');
    }

    this.store = resolveStore(config.store);
    this.tokenTtlSeconds = seconds(config.tokenTtlSeconds, 3600, 'tokenTtlSeconds');
    this.challengeTtlSeconds = seconds(config.challengeTtlSeconds, 300, 'challengeTtlSeconds');
    this.clockSkewSeconds = seconds(config.clockSkewSeconds, 60, 'clockSkewSeconds', 0);
    this.proofMaxAgeSeconds = seconds(config.proofMaxAgeSeconds, 60, 'proofMaxAgeSeconds');
    this.oneTimeChallenges = flag(config.oneTimeChallenges, 'oneTimeChallenges', this.store !== undefined);
    this.oneTimeProofs = flag(config.oneTimeProofs, 'oneTimeProofs', false);
    this.exposeErrorDetails = flag(config.exposeErrorDetails, 'exposeErrorDetails', false);
    this.enforce = enforceOption(config.enforce);
    // null, as for other options, means unset.
    this.onEvent = hook(config.onEvent ?? undefined, 'onEvent');
    this.now = hook(config.now ?? undefined, 'now') ?? Date.now;
    const issuer = config.issuer ?? 'app-check';
    if (typeof issuer !== 'string' || !ISSUER_PATTERN.test(issuer)) {
      throw new AppCheckError('misconfigured', 'issuer must be 1 to 256 printable ASCII characters, without " or \\');
    }
    if (this.oneTimeChallenges && !this.store) {
      throw new AppCheckError('misconfigured', 'oneTimeChallenges requires a store');
    }
    // Without an atomic add, concurrent copies of one proof could all get through.
    if (this.oneTimeProofs && typeof this.store?.add !== 'function') {
      throw new AppCheckError('misconfigured', 'oneTimeProofs requires a store that implements add');
    }
    // Likewise concurrent exchanges with one challenge, each of which would get a token.
    if (this.oneTimeChallenges && (config.ios || config.android) && typeof this.store?.add !== 'function') {
      throw new AppCheckError('misconfigured', 'ios and android require a store that implements add (or oneTimeChallenges: false)');
    }
    if (config.proofHosts !== undefined) {
      const hosts = Array.isArray(config.proofHosts)
        ? config.proofHosts.map((host) => (typeof host === 'string' ? canonicalProofHost(host) : ''))
        : [];
      if (hosts.length === 0 || hosts.some((host) => !isProofHost(host))) {
        throw new AppCheckError('misconfigured', 'proofHosts must list host names, e.g. ["api.example.com"]');
      }
      this.proofHosts = [...new Set(hosts)];
    }

    // Entries are trimmed and empties dropped so the list can come straight from a split env var.
    this.debugTokens = (stringList(config.debugTokens, 'debugTokens') ?? []).map((token) => token.trim()).filter(Boolean);
    if (this.debugTokens.some((token) => token.length < MIN_SECRET_LENGTH || token.length > MAX_DEBUG_TOKEN_LENGTH)) {
      throw new AppCheckError(
        'misconfigured',
        `debugTokens entries must be ${MIN_SECRET_LENGTH} to ${MAX_DEBUG_TOKEN_LENGTH} characters`,
      );
    }

    if (config.ios) this.ios = this.resolveIos(config.ios);
    if (config.android) this.android = this.resolveAndroid(config.android);

    const keys = secrets.length > 0 ? new HmacKeyRing(secrets) : undefined;
    if (keys) this.challenges = new ChallengeService(keys, this.challengeTtlSeconds);
    this.tokens = new TokenService(
      tokenKeys ?? new HmacTokenKeys(keys!),
      issuer,
      this.tokenTtlSeconds,
      this.clockSkewSeconds,
      this.debugTokens.length > 0,
      flag(config.acceptDevelopmentTokens, 'acceptDevelopmentTokens', this.ios?.allowDevelopment ?? false),
    );

    // So `fetch` can be passed around as a plain request handler.
    this.fetch = this.fetch.bind(this);
  }

  /** Validates `ios` and applies its defaults. */
  private resolveIos(ios: IosConfig): ResolvedIos {
    section(ios, 'ios');
    if (!this.store) throw new AppCheckError('misconfigured', 'ios requires a store for device keys');
    const bundleIds = appIdentifiers(ios.bundleId, 'ios.bundleId');
    if (!ios.teamId || bundleIds.length === 0) {
      throw new AppCheckError('misconfigured', 'ios.teamId and ios.bundleId are required');
    }
    // Catches the usual mix-ups (a bundle ID or an Apple ID in its place) before any device is turned away.
    if (!/^[A-Z0-9]{10}$/.test(ios.teamId)) {
      throw new AppCheckError('misconfigured', 'ios.teamId must be the 10-character App ID prefix, e.g. "ABCDE12345"');
    }
    let root: Certificate;
    try {
      const anchor = ios.rootCertificate ?? APPLE_APP_ATTEST_ROOT_CA_PEM;
      root = parseCertificate(typeof anchor === 'string' ? pemToDer(anchor) : anchor);
    } catch (error) {
      throw new AppCheckError('misconfigured', 'ios.rootCertificate could not be parsed', { cause: error });
    }
    const categories = ios.allowedValidationCategories;
    const isCategory = (value: unknown) => Number.isSafeInteger(value) && (value as number) >= 0;
    if (categories !== undefined && !(Array.isArray(categories) && categories.length > 0 && categories.every(isCategory))) {
      throw new AppCheckError('misconfigured', 'ios.allowedValidationCategories must list validation categories, e.g. [4]');
    }
    return {
      appIds: bundleIds.map((bundleId) => `${ios.teamId}.${bundleId}`),
      allowDevelopment: flag(ios.allowDevelopment, 'ios.allowDevelopment', false),
      keyTtlSeconds: seconds(ios.keyTtlSeconds, 90 * DAY_SECONDS, 'ios.keyTtlSeconds'),
      reattestAfterSeconds:
        ios.reattestAfterSeconds === undefined ? undefined : seconds(ios.reattestAfterSeconds, 0, 'ios.reattestAfterSeconds'),
      allowedValidationCategories: categories,
      root,
      check: hook(ios.checkAttestation, 'ios.checkAttestation'),
    };
  }

  /** Validates `android` and applies its defaults. */
  private resolveAndroid(android: AndroidConfig): ResolvedAndroid {
    section(android, 'android');
    if (!this.store) throw new AppCheckError('misconfigured', 'android requires a store for device keys');
    const packageNames = appIdentifiers(android.packageName, 'android.packageName');
    if (packageNames.length === 0) throw new AppCheckError('misconfigured', 'android.packageName is required');
    // The signing certificate is the only thing that tells the genuine app from a repackaged one.
    const certificateDigests = (stringList(android.certificateSha256Digests, 'android.certificateSha256Digests') ?? []).map(
      (digest) => decodeDigest(digest, 'android.certificateSha256Digests'),
    );
    if (certificateDigests.length === 0) {
      throw new AppCheckError('misconfigured', 'android.certificateSha256Digests is required');
    }
    // One flow at a time: with both, a device could take whichever is easier to pass.
    if (Boolean(android.playIntegrity) === Boolean(android.keyAttestation)) {
      throw new AppCheckError('misconfigured', 'android needs exactly one of playIntegrity and keyAttestation');
    }
    return {
      packageNames,
      certificateDigests,
      acceptedDigests: new Set(certificateDigests.map(base64UrlEncode)),
      playIntegrity: android.playIntegrity ? this.resolvePlayIntegrity(android.playIntegrity) : undefined,
      keyAttestation: android.keyAttestation ? resolveKeyAttestation(android.keyAttestation) : undefined,
    };
  }

  /** Validates `android.playIntegrity` and applies its defaults. */
  private resolvePlayIntegrity(config: PlayIntegrityConfig): ResolvedPlayIntegrity {
    const name = 'android.playIntegrity';
    section(config, name);
    if (Boolean(config.responseKeys) === Boolean(config.googleApi)) {
      throw new AppCheckError('misconfigured', 'android.playIntegrity needs exactly one of responseKeys and googleApi');
    }
    const appRecognition = (stringList(config.appRecognition, `${name}.appRecognition`) ?? ['PLAY_RECOGNIZED']) as AppRecognitionVerdict[];
    const deviceIntegrity = (stringList(config.deviceIntegrity, `${name}.deviceIntegrity`) ?? [
      'MEETS_DEVICE_INTEGRITY',
    ]) as DeviceRecognitionLabel[];
    const playProtect = stringList(config.playProtect, `${name}.playProtect`) as PlayProtectVerdict[] | undefined;
    // UNEVALUATED means Play checked nothing about the app, not even its signing certificate.
    if (appRecognition.length === 0 || appRecognition.some((verdict) => verdict === 'UNEVALUATED' || !APP_RECOGNITION_VERDICTS.includes(verdict))) {
      throw new AppCheckError('misconfigured', "android.playIntegrity.appRecognition accepts 'PLAY_RECOGNIZED' and 'UNRECOGNIZED_VERSION'");
    }
    if (deviceIntegrity.length === 0 || deviceIntegrity.some((label) => !DEVICE_RECOGNITION_LABELS.includes(label))) {
      throw new AppCheckError('misconfigured', `android.playIntegrity.deviceIntegrity accepts ${DEVICE_RECOGNITION_LABELS.join(', ')}`);
    }
    if (playProtect && playProtect.some((verdict) => !PLAY_PROTECT_VERDICTS.includes(verdict))) {
      throw new AppCheckError('misconfigured', `android.playIntegrity.playProtect accepts ${PLAY_PROTECT_VERDICTS.join(', ')}`);
    }
    return {
      decoder: config.responseKeys
        ? new LocalIntegrityDecoder(config.responseKeys)
        : new GoogleIntegrityDecoder(config.googleApi!, this.now),
      needsPackageName: !config.responseKeys,
      appRecognition,
      deviceIntegrity,
      requireLicensed: flag(config.requireLicensed, `${name}.requireLicensed`, false),
      playProtect,
      allowTestResponses: flag(config.allowTestResponses, `${name}.allowTestResponses`, false),
      reattestAfterSeconds: seconds(config.reattestAfterSeconds, 30 * DAY_SECONDS, 'android.playIntegrity.reattestAfterSeconds'),
      check: hook(config.checkVerdict, 'android.playIntegrity.checkVerdict'),
      hardwareKey: config.hardwareKey ? resolveHardwareKey(config.hardwareKey) : undefined,
    };
  }

  // ---------------------------------------------------------------- exchanges

  async createChallenge(): Promise<ChallengeResponse> {
    const { challenge } = await this.requireChallenges().issue(this.nowSeconds());
    return { challenge, expiresIn: this.challengeTtlSeconds };
  }

  attestIos(input: IosAttestInput): Promise<ExchangeResponse> {
    return this.exchange('ios/attest', 'ios', async () => {
      const ios = this.requireIos();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const keyId = decodeField(input.keyId, 'keyId', MAX_FIELD_LENGTH.keyId);
      if (keyId.length !== 32) throw new AppCheckError('invalid_request', 'keyId must be 32 bytes');

      const attested = await verifyAttestation({
        attestation: decodeField(input.attestation, 'attestation', MAX_FIELD_LENGTH.attestation),
        keyId,
        clientDataHash: await sha256(utf8(input.challenge)),
        appIds: ios.appIds,
        allowDevelopment: ios.allowDevelopment,
        root: ios.root,
        nowMs: this.now(),
        clockSkewMs: this.clockSkewSeconds * 1000,
      });
      const category = attested.extensions.validationCategory;
      if (ios.allowedValidationCategories && (category === undefined || !ios.allowedValidationCategories.includes(category))) {
        throw new AppCheckError('attestation_rejected', `validation category ${category ?? 'missing'} is not accepted`);
      }
      if (ios.check) {
        await runCheck('checkAttestation', 'attestation', () =>
          ios.check!({
            appId: attested.appId,
            keyId: input.keyId,
            publicKey: attested.publicKey,
            environment: attested.environment,
            receipt: attested.receipt,
            extensions: attested.extensions,
          }),
        );
      }

      const deviceId = `ios:${base64UrlEncode(keyId)}`;
      const development = attested.environment === 'development';
      const response = await this.issueToken(
        { platform: 'ios', appId: attested.appId, deviceId, proofKey: proofKeyOf(attested.publicKey), development },
        now,
      );
      await this.useChallenge(challenge, now, async () => {
        // A key can only be attested once on the device, so an existing record means this is a
        // retry of the same attestation. Keep the record: overwriting would reset its counter.
        if ((await store.get(deviceId)) !== null) return;
        const record: IosKeyRecord = {
          pk: base64UrlEncode(attested.publicKey),
          c: 0,
          at: now,
          app: attested.appId,
          dev: development ? 1 : undefined,
          vc: category,
        };
        await store.put(deviceId, JSON.stringify(record), { ttlSeconds: ios.keyTtlSeconds });
      });
      return { response, event: { deviceId, appId: attested.appId, extensions: attested.extensions } };
    });
  }

  assertIos(input: IosAssertInput): Promise<ExchangeResponse> {
    return this.exchange('ios/assert', 'ios', async () => {
      const ios = this.requireIos();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const deviceId = `ios:${base64UrlEncode(decodeField(input.keyId, 'keyId', MAX_FIELD_LENGTH.keyId))}`;

      const record = parseRecord<IosKeyRecord>(await store.get(deviceId));
      if (!record || !ios.appIds.includes(record.app)) {
        throw new AppCheckError('unknown_key', 'no App Attest key is registered under this keyId');
      }
      // The policy may have been tightened since the key was attested.
      const development = record.dev === 1;
      if (development && !ios.allowDevelopment) {
        throw new AppCheckError('reattestation_required', 'development-environment keys are no longer accepted');
      }
      const categories = ios.allowedValidationCategories;
      if (categories && (record.vc === undefined || !categories.includes(record.vc))) {
        throw new AppCheckError('reattestation_required', `validation category ${record.vc ?? 'missing'} is no longer accepted`);
      }
      if (ios.reattestAfterSeconds !== undefined && !(now - record.at < ios.reattestAfterSeconds)) {
        throw new AppCheckError('reattestation_required', 'App Attest key is due for a new attestation');
      }

      const asserted = await verifyAssertion({
        assertion: decodeField(input.assertion, 'assertion', MAX_FIELD_LENGTH.assertion),
        clientDataHash: await sha256(utf8(input.challenge)),
        publicKey: base64Decode(record.pk),
        appId: record.app,
        // A record without a readable counter (hand-edited, say) counts from 0, as right after attestation.
        previousCounter: Number.isSafeInteger(record.c) && record.c >= 0 ? record.c : 0,
      });
      const response = await this.issueToken(
        { platform: 'ios', appId: record.app, deviceId, proofKey: proofKeyOf(base64Decode(record.pk)), development },
        now,
      );
      // Persisting the counter also slides the key's expiry forward. The store has no
      // compare-and-swap: reading the record again right before writing keeps a refresh that
      // finished meanwhile from moving the counter back, and a key deleted meanwhile deleted.
      // That narrows the race between concurrent refreshes of one key without closing it.
      await this.useChallenge(challenge, now, async () => {
        const latest = parseRecord<IosKeyRecord>(await store.get(deviceId));
        if (!latest) throw new AppCheckError('unknown_key', 'no App Attest key is registered under this keyId');
        const counter = Math.max(asserted.counter, Number.isSafeInteger(latest.c) ? latest.c : 0);
        await store.put(deviceId, JSON.stringify({ ...latest, c: counter }), { ttlSeconds: ios.keyTtlSeconds });
      });
      return { response, event: { deviceId, appId: record.app, extensions: asserted.extensions } };
    });
  }

  attestAndroidKeyAttestation(input: AndroidKeyAttestationInput): Promise<ExchangeResponse> {
    return this.exchange('android/key-attestation', 'android', async () => {
      const android = this.requireAndroid();
      const policy = android.keyAttestation;
      if (!policy) throw new AppCheckError('platform_not_configured', 'android.keyAttestation is not configured');
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      if (input.packageName !== undefined && !android.packageNames.includes(input.packageName)) {
        throw new AppCheckError('invalid_request', 'packageName is not configured');
      }
      const candidates = input.packageName === undefined ? android.packageNames : [input.packageName];
      const certificates = input.certificateChain;
      if (!Array.isArray(certificates) || certificates.length < 2 || certificates.length > 8) {
        throw new AppCheckError('invalid_request', 'certificateChain must be the certificate chain, leaf first');
      }
      const chain = certificates.map((certificate, index) =>
        decodeField(certificate, `certificateChain[${index}]`, MAX_FIELD_LENGTH.certificate),
      );
      const signature = parseEcdsaSignature(decodeField(input.signature, 'signature', MAX_FIELD_LENGTH.signature));

      // Offline apart from the status list, a static file refreshed about once a day.
      const status = policy.revocation ? await policy.revocation.attestationSnapshot(store, this.now()) : undefined;
      const attested = await verifyKeyAttestation({
        chain,
        roots: policy.roots,
        revokedSerials: status?.serials ?? new Set<string>(),
        nowMs: this.now(),
        clockSkewMs: this.clockSkewSeconds * 1000,
      });
      const packageName = acceptKeyDescription(attested, input.challenge, candidates, android, policy);
      const description = attested.keyDescription;
      if (policy.requireRemoteProvisioning && attested.provisioning !== 'remote') {
        throw new AppCheckError('attestation_rejected', 'attestation key is factory-provisioned, and only RKP is accepted');
      }
      const patchLevel = description.hardwareEnforced.osPatchLevel;
      if (policy.minPatchLevel !== undefined && !(patchLevel !== undefined && patchLevel >= policy.minPatchLevel)) {
        throw new AppCheckError('attestation_rejected', `security patch level ${patchLevel ?? 'missing'} is too old`);
      }
      // The chain is public: only whoever holds the attested key can sign the challenge with it.
      await verifyChallengeSignature(attested.publicKey, signature, input.challenge, 'the attested key');
      if (policy.check) {
        await runCheck('checkAttestation', 'attestation', () =>
          policy.check!(description, {
            packageName,
            provisioning: attested.provisioning,
            chainSerials: [...attested.chainSerials],
          }),
        );
      }

      const keyId = base64UrlEncode(await sha256(attested.publicKey));
      const deviceId = `android:${keyId}`;
      const response = await this.issueToken(
        { platform: 'android', appId: packageName, deviceId, proofKey: proofKeyOf(attested.publicKey), development: false },
        now,
      );
      // What the policy checked, so later refreshes can be held to a policy tightened since,
      // and to revocations published since.
      const record: AndroidKeyRecord = {
        pk: base64UrlEncode(attested.publicKey),
        at: now,
        app: packageName,
        sig: description.softwareEnforced.attestationApplicationId?.signatureDigests.map(base64UrlEncode) ?? [],
        ...hardwareRecordFields(attested),
        pl: patchLevel,
      };
      // The record expires when the key is due for re-attestation.
      await this.useChallenge(challenge, now, () =>
        store.put(deviceId, JSON.stringify(record), { ttlSeconds: policy.reattestAfterSeconds }),
      );
      return {
        response: { ...response, keyId },
        event: { deviceId, appId: packageName, warning: staleWarning(status, this.now()) },
      };
    });
  }

  attestAndroidPlayIntegrity(input: AndroidPlayIntegrityInput): Promise<ExchangeResponse> {
    return this.exchange('android/play-integrity', 'android', async () => {
      const android = this.requireAndroid();
      const integrity = android.playIntegrity;
      if (!integrity) throw new AppCheckError('platform_not_configured', 'android.playIntegrity is not configured');
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      if (input.packageName !== undefined && !android.packageNames.includes(input.packageName)) {
        throw new AppCheckError('invalid_request', 'packageName is not configured');
      }
      if (typeof input.integrityToken !== 'string' || input.integrityToken === '') {
        throw new AppCheckError('invalid_request', 'integrityToken is required');
      }
      if (input.integrityToken.length > MAX_FIELD_LENGTH.integrityToken) {
        throw new AppCheckError('invalid_request', 'integrityToken is too long');
      }
      // Before any signature or certificate is checked: a request that names no package cannot get further.
      const packageName =
        input.packageName ?? (android.packageNames.length === 1 || !integrity.needsPackageName ? android.packageNames[0] : undefined);
      if (packageName === undefined) {
        throw new AppCheckError('invalid_request', 'packageName is required when several packages are configured');
      }

      // The device key must be a P-256 key, and the caller must hold it.
      const publicKey = decodeField(input.publicKey, 'publicKey', MAX_FIELD_LENGTH.publicKey);
      const signature = parseEcdsaSignature(decodeField(input.signature, 'signature', MAX_FIELD_LENGTH.signature));
      await verifyChallengeSignature(publicKey, signature, input.challenge, 'publicKey');
      const candidates = input.packageName === undefined ? android.packageNames : [input.packageName];
      // Checked before the verdict, which may cost a call to Google.
      const hardware = integrity.hardwareKey
        ? await this.verifyHardwareKey(integrity.hardwareKey, input.certificateChain, publicKey, input.challenge, candidates)
        : undefined;

      const verdict = await integrity.decoder.decode(input.integrityToken, packageName);
      const reason = evaluateIntegrityVerdict(verdict, {
        packageNames: candidates,
        requestHash: await playIntegrityRequestHash(input.challenge, publicKey),
        certificateDigests: android.certificateDigests,
        appRecognition: integrity.appRecognition,
        deviceIntegrity: integrity.deviceIntegrity,
        requireLicensed: integrity.requireLicensed,
        playProtect: integrity.playProtect,
        allowTestResponses: integrity.allowTestResponses,
        nowMs: this.now(),
        maxAgeMs: this.challengeTtlSeconds * 1000,
        clockSkewMs: this.clockSkewSeconds * 1000,
      });
      if (reason) throw new AppCheckError('attestation_rejected', reason);
      const appId = verdict.requestDetails!.requestPackageName!;
      // The key was made by the same app the verdict is about.
      if (hardware && hardware.packageName !== appId) {
        throw new AppCheckError('attestation_rejected', 'certificateChain was made by a different package than the verdict names');
      }
      if (integrity.check) await runCheck('checkVerdict', 'verdict', () => integrity.check!(verdict, { packageName: appId }));

      const keyId = base64UrlEncode(await sha256(publicKey));
      const deviceId = `android:${keyId}`;
      const response = await this.issueToken(
        { platform: 'android', appId, deviceId, proofKey: proofKeyOf(publicKey), development: false },
        now,
      );
      const app = verdict.appIntegrity;
      const record: AndroidKeyRecord = {
        m: 'pi',
        pk: base64UrlEncode(publicKey),
        at: now,
        app: appId,
        sig: (app?.certificateSha256Digest ?? []).flatMap((digest) => {
          try {
            return [base64UrlEncode(base64Decode(String(digest)))];
          } catch {
            return [];
          }
        }),
        dv: deviceLabels(verdict),
        ar: app?.appRecognitionVerdict ?? 'UNEVALUATED',
        lic: verdict.accountDetails?.appLicensingVerdict === 'LICENSED' ? 1 : undefined,
        pp: verdict.environmentDetails?.playProtectVerdict,
        ...(hardware ? { hw: 1, ...hardwareRecordFields(hardware.attested) } : {}),
      };
      await this.useChallenge(challenge, now, () =>
        store.put(deviceId, JSON.stringify(record), { ttlSeconds: integrity.reattestAfterSeconds }),
      );
      return { response: { ...response, keyId }, event: { deviceId, appId, warning: staleWarning(hardware?.status, this.now()) } };
    });
  }

  assertAndroid(input: AndroidAssertInput): Promise<ExchangeResponse> {
    return this.exchange('android/assert', 'android', async () => {
      const android = this.requireAndroid();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const deviceId = `android:${base64UrlEncode(decodeField(input.keyId, 'keyId', MAX_FIELD_LENGTH.keyId))}`;

      const record = parseRecord<AndroidKeyRecord>(await store.get(deviceId));
      if (!record || !android.packageNames.includes(record.app)) {
        throw new AppCheckError('unknown_key', 'no device key is registered under this keyId');
      }
      // Each attestation flow has its own lifetime and its own policy to re-apply.
      const integrity = record.m === 'pi' ? android.playIntegrity : undefined;
      const hardware = record.m === 'pi' ? undefined : android.keyAttestation;
      if (!integrity && !hardware) {
        throw new AppCheckError('reattestation_required', 'the way this device key was attested is no longer accepted');
      }
      const lifetime = (integrity ?? hardware)!.reattestAfterSeconds;
      // Written this way round so that a record without a readable `at` is due as well.
      if (!(now - record.at < lifetime)) {
        throw new AppCheckError('reattestation_required', 'device key is due for a new attestation');
      }
      const drift = integrity
        ? playIntegrityPolicyDrift(record, android, integrity)
        : keyAttestationPolicyDrift(record, android, hardware!);
      if (drift) throw new AppCheckError('reattestation_required', drift);

      const signature = parseEcdsaSignature(decodeField(input.signature, 'signature', MAX_FIELD_LENGTH.signature));
      let key: CryptoKey;
      try {
        const spki = base64Decode(record.pk);
        checkP256Point(ecPointFromSpki(spki));
        key = await importEcPublicKey(spki, 'P-256');
      } catch {
        // Such as a compressed key registered by an older version: no request proof could
        // ever be checked against the tokens it would get.
        throw new AppCheckError('reattestation_required', 'the registered device key is not an uncompressed P-256 key');
      }
      if (!(await verifyEcdsa(key, 'SHA-256', signature, utf8(input.challenge)))) {
        throw new AppCheckError('assertion_rejected', 'signature does not match the registered device key');
      }

      // An attestation key revoked since this key was registered (a leaked keybox, say)
      // takes the key with it. The list is cached, so this rarely costs any I/O.
      let warning: string | undefined;
      const revocation = hardware?.revocation ?? integrity?.hardwareKey?.revocation;
      if (revocation && record.rv) {
        let status: RevocationSnapshot | undefined;
        try {
          status = await revocation.snapshot(store, this.now());
        } catch {
          // The key passed the check when it was registered; a refresh is not held up
          // by the status list being unreachable.
          warning = 'attestation status list is unavailable; revocation was not re-checked';
        }
        if (status && anySerialRevoked(record.rv, status.serials)) {
          await store.delete(deviceId).catch(() => undefined);
          throw new AppCheckError('reattestation_required', 'an attestation certificate of this key has been revoked');
        }
        warning ??= staleWarning(status, this.now());
      }
      const response = await this.issueToken(
        { platform: 'android', appId: record.app, deviceId, proofKey: proofKeyOf(base64Decode(record.pk)), development: false },
        now,
      );
      await this.useChallenge(challenge, now);
      return { response, event: { deviceId, appId: record.app, warning } };
    });
  }

  exchangeDebugToken(input: DebugExchangeInput): Promise<ExchangeResponse> {
    const platform = input.platform === 'ios' || input.platform === 'android' ? input.platform : undefined;
    return this.exchange('debug', platform, async () => {
      // Without debugTokens the route behaves as if it did not exist.
      if (this.debugTokens.length === 0) throw new AppCheckError('not_found', 'debug tokens are not enabled');
      if (!platform) throw new AppCheckError('invalid_request', 'platform must be "ios" or "android"');
      const { debugToken } = input;
      if (typeof debugToken !== 'string' || debugToken === '' || debugToken.length > MAX_DEBUG_TOKEN_LENGTH) {
        throw new AppCheckError('invalid_request', 'debugToken is required');
      }
      const appId = platform === 'ios' ? this.requireIos().appIds[0] : this.requireAndroid().packageNames[0];

      // Digests are compared instead of the secrets so timing reveals nothing about them.
      this.debugDigests ??= await Promise.all(this.debugTokens.map((token) => sha256(utf8(token))));
      const presented = await sha256(utf8(debugToken.trim()));
      let registered = false;
      for (const digest of this.debugDigests) registered = equalBytes(digest, presented) || registered;
      if (!registered) throw new AppCheckError('attestation_rejected', 'debug token is not registered');

      // Names the debug secret without revealing it, so logs and rate limits can tell developers apart.
      const deviceId = `debug:${base64UrlEncode(presented).slice(0, 16)}`;
      return {
        response: await this.issueToken(
          { platform, appId, deviceId, proofKey: '', development: false, debug: true },
          this.nowSeconds(),
        ),
        event: { deviceId, appId },
      };
    });
  }

  verifyToken(token: string | null | undefined): Promise<VerifiedAppToken> {
    return this.tokens.verify(typeof token === 'string' ? token.trim() : token, this.nowSeconds());
  }

  verifyProof(token: VerifiedAppToken, input: ProofInput): Promise<void> {
    return verifyProof(token, input, {
      nowSeconds: this.nowSeconds(),
      maxAgeSeconds: this.proofMaxAgeSeconds,
      hosts: this.proofHosts,
      // Kept while a proof with that nonce could still be accepted, from either side of the window.
      // The store may keep its own clock: the skew is added on top of the proof's remaining life.
      remember: this.oneTimeProofs
        ? (deviceId, nonce, ttlSeconds) => this.addOnce(`proof:${deviceId}:${nonce}`, ttlSeconds + this.clockSkewSeconds)
        : undefined,
    });
  }

  verifyRequest(request: Request, options: VerifyRequestOptions = {}): Promise<VerifiedAppToken> {
    return this.verifyWebRequest(request, options);
  }

  check(input: CheckInput, options?: CheckOptions): Promise<RequestCheckResult> {
    return this.checked(input?.method, input?.path, options?.enforce, async (seen) => {
      if (typeof input !== 'object' || input === null) {
        throw new AppCheckError('misconfigured', 'check needs { token, proof, method, path, body, authorization }');
      }
      const caller = await this.verifyToken(input.token);
      seen(caller);
      await this.verifyProof(caller, input);
      return caller;
    });
  }

  checkRequest(request: Request, options: CheckRequestOptions = {}): Promise<RequestCheckResult> {
    const path = typeof request?.url === 'string' ? URL.parse(request.url)?.pathname : undefined;
    return this.checked(request?.method, path, options?.enforce, (seen) => this.verifyWebRequest(request, options, seen));
  }

  /** `verifyRequest`; `seen` gets the token once it is valid, before the proof is checked. */
  private async verifyWebRequest(
    request: Request,
    options: VerifyRequestOptions,
    seen?: (caller: VerifiedAppToken) => void,
  ): Promise<VerifiedAppToken> {
    const bodyLimit = maxBodyBytes(options.maxBodyBytes); // a bad option fails every request, not only some
    const token = await this.verifyToken(request.headers.get(options.header ?? 'x-app-check'));
    seen?.(token);
    if (options.requireProof ?? true) {
      const url = new URL(request.url);
      await this.verifyProof(token, {
        proof: request.headers.get(options.proofHeader ?? 'x-app-check-proof'),
        host: options.host ?? url.host,
        method: request.method,
        path: url.pathname + url.search,
        authorization: request.headers.get('authorization'),
        // Cloned so the handler can still read the body afterwards.
        body:
          options.verifyBody === false
            ? 'unchecked'
            : async () => {
                if (request.bodyUsed) {
                  throw new AppCheckError('misconfigured', 'verifyRequest needs the unread request: call it before reading the body');
                }
                return readBytes(request.clone(), bodyLimit, payloadTooLarge);
              },
      });
    }
    return token;
  }

  // --------------------------------------------------------------------- HTTP

  async handle(route: string, body: unknown): Promise<AppCheckHttpResult> {
    try {
      const fields = (body ?? {}) as Record<string, unknown>;
      if (typeof fields !== 'object' || Array.isArray(fields)) {
        throw new AppCheckError('invalid_request', 'body must be a JSON object');
      }
      let result: ChallengeResponse | ExchangeResponse;
      // Each field is checked for its type and length here; the exchanges check the lengths again.
      switch (route.replace(/^\/+|\/+$/g, '')) {
        case 'challenge':
          result = await this.createChallenge();
          break;
        case 'ios/attest':
          result = await this.attestIos({
            keyId: text(fields, 'keyId', MAX_FIELD_LENGTH.keyId),
            challenge: text(fields, 'challenge', MAX_FIELD_LENGTH.challenge),
            attestation: text(fields, 'attestation', MAX_FIELD_LENGTH.attestation),
          });
          break;
        case 'ios/assert':
          result = await this.assertIos({
            keyId: text(fields, 'keyId', MAX_FIELD_LENGTH.keyId),
            challenge: text(fields, 'challenge', MAX_FIELD_LENGTH.challenge),
            assertion: text(fields, 'assertion', MAX_FIELD_LENGTH.assertion),
          });
          break;
        case 'android/play-integrity':
          result = await this.attestAndroidPlayIntegrity({
            challenge: text(fields, 'challenge', MAX_FIELD_LENGTH.challenge),
            integrityToken: text(fields, 'integrityToken', MAX_FIELD_LENGTH.integrityToken),
            publicKey: text(fields, 'publicKey', MAX_FIELD_LENGTH.publicKey),
            signature: text(fields, 'signature', MAX_FIELD_LENGTH.signature),
            certificateChain: fields.certificateChain === undefined ? undefined : certificateList(fields.certificateChain),
            packageName: fields.packageName === undefined ? undefined : text(fields, 'packageName', MAX_FIELD_LENGTH.packageName),
          });
          break;
        case 'android/key-attestation':
          result = await this.attestAndroidKeyAttestation({
            challenge: text(fields, 'challenge', MAX_FIELD_LENGTH.challenge),
            certificateChain: certificateList(fields.certificateChain),
            signature: text(fields, 'signature', MAX_FIELD_LENGTH.signature),
            packageName: fields.packageName === undefined ? undefined : text(fields, 'packageName', MAX_FIELD_LENGTH.packageName),
          });
          break;
        case 'android/assert':
          result = await this.assertAndroid({
            keyId: text(fields, 'keyId', MAX_FIELD_LENGTH.keyId),
            challenge: text(fields, 'challenge', MAX_FIELD_LENGTH.challenge),
            signature: text(fields, 'signature', MAX_FIELD_LENGTH.signature),
          });
          break;
        case 'debug':
          // Validated inside, so a server without debugTokens answers 404 whatever the body.
          result = await this.exchangeDebugToken({
            debugToken: fields.debugToken as string,
            platform: fields.platform as Platform,
          });
          break;
        default:
          throw new AppCheckError('not_found');
      }
      return { status: 200, headers: { ...RESPONSE_HEADERS }, body: { ...result } };
    } catch (error) {
      return this.errorResult(error);
    }
  }

  async handleRequest(route: string, request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      const result = this.errorResult(new AppCheckError('method_not_allowed'));
      return toResponse({ ...result, headers: { ...result.headers, allow: 'POST' } });
    }
    let body: unknown;
    try {
      const raw = await readBody(request, MAX_BODY_BYTES);
      body = raw.trim() === '' ? {} : JSON.parse(raw);
    } catch (error) {
      return toResponse(
        this.errorResult(isAppCheckError(error) ? error : new AppCheckError('invalid_request', 'body is not valid JSON')),
      );
    }
    return toResponse(await this.handle(route, body));
  }

  async fetch(request: Request, options?: { basePath?: string }): Promise<Response> {
    const path = new URL(request.url).pathname.replace(/\/+$/, '');
    let route: string | undefined;
    if (options?.basePath !== undefined) {
      const base = `/${options.basePath.replace(/^\/+|\/+$/g, '')}`.replace(/^\/$/, '');
      const rest = path.startsWith(`${base}/`) ? path.slice(base.length + 1) : undefined;
      route = ROUTES.find((candidate) => candidate === rest);
    } else {
      route = ROUTES.find((candidate) => path.endsWith(`/${candidate}`));
    }
    if (!route) return toResponse(this.errorResult(new AppCheckError('not_found')));
    return this.handleRequest(route, request);
  }

  errorResult(error: unknown): AppCheckHttpResult {
    const known = isAppCheckError(error) ? error : new AppCheckError('internal_error', undefined, { cause: error });
    const headers: Record<string, string> = { ...RESPONSE_HEADERS };
    if (known.retryAfterSeconds !== undefined) headers['retry-after'] = String(known.retryAfterSeconds);
    return {
      status: known.status,
      headers,
      body: {
        error: {
          code: known.code,
          message: this.exposeErrorDetails ? known.message : known.publicMessage,
        },
      },
    };
  }

  // ---------------------------------------------------------------- internals

  private nowSeconds(): number {
    return Math.floor(this.now() / 1000);
  }

  private requireIos(): ResolvedIos {
    if (!this.ios) throw new AppCheckError('platform_not_configured', 'ios is not configured');
    return this.ios;
  }

  private requireAndroid(): ResolvedAndroid {
    if (!this.android) throw new AppCheckError('platform_not_configured', 'android is not configured');
    return this.android;
  }

  private requireChallenges(): ChallengeService {
    // A service that only verifies tokens does not serve the exchange routes.
    if (!this.challenges) throw new AppCheckError('not_found', 'challenges need a secret; this service only verifies tokens');
    return this.challenges;
  }

  private requireStore(): AppCheckStore {
    if (!this.store) throw new AppCheckError('misconfigured', 'device keys require a store');
    return this.store;
  }

  /** Verifies a challenge and, with `oneTimeChallenges`, that it is unused. `useChallenge` marks it used. */
  private async checkChallenge(challenge: string, nowSeconds: number): Promise<VerifiedChallenge> {
    if (typeof challenge !== 'string') throw new AppCheckError('invalid_request', 'challenge is required');
    const verified = await this.requireChallenges().verify(challenge, nowSeconds);
    if (this.oneTimeChallenges && (await this.requireStore().get(`challenge:${verified.id}`)) !== null) {
      throw new AppCheckError('invalid_challenge', 'challenge was already used');
    }
    return verified;
  }

  /**
   * Marks a challenge used, then runs `write`, which stores what the exchange established.
   * Called once the exchange is verified and its token signed, so a failed attempt can be
   * retried with the same challenge. Of several requests with one challenge, only the one
   * that marks it gets to write and to answer with a token; the others throw here. When
   * `write` fails the mark is taken back, so that the client's retry still goes through.
   */
  private async useChallenge(challenge: VerifiedChallenge, nowSeconds: number, write?: () => Promise<void>): Promise<void> {
    if (this.oneTimeChallenges) {
      const ttlSeconds = Math.max(1, challenge.expiresAt - nowSeconds + this.clockSkewSeconds);
      if (!(await this.addOnce(`challenge:${challenge.id}`, ttlSeconds))) {
        throw new AppCheckError('invalid_challenge', 'challenge was already used');
      }
    }
    try {
      await write?.();
    } catch (error) {
      if (this.oneTimeChallenges) await this.requireStore().delete(`challenge:${challenge.id}`).catch(() => undefined);
      throw error;
    }
  }

  /**
   * Records `key` and returns true, or returns false when it is already recorded, atomically.
   * Only called when the constructor made sure the store implements `add`.
   */
  private async addOnce(key: string, ttlSeconds: number): Promise<boolean> {
    const store = this.requireStore();
    if (!store.add) throw new AppCheckError('misconfigured', 'the store does not implement add');
    return store.add(key, '1', { ttlSeconds });
  }

  /**
   * Play Integrity with `hardwareKey`: the device key's certificate chain must lead to a
   * Google root, certify exactly the key the verdict is bound to, carry the challenge,
   * and describe a locked, verified device and one of our apps. A verdict relayed from
   * another device does not change what the key's own hardware reports.
   */
  private async verifyHardwareKey(
    policy: ResolvedHardwareKey,
    certificates: string[] | undefined,
    publicKey: Uint8Array,
    challenge: string,
    candidates: string[],
  ): Promise<{ attested: KeyAttestationResult; packageName: string; status?: RevocationSnapshot }> {
    if (!Array.isArray(certificates) || certificates.length < 2 || certificates.length > 8) {
      throw new AppCheckError('invalid_request', "certificateChain is required: the device key's certificate chain, leaf first");
    }
    const chain = certificates.map((certificate, index) =>
      decodeField(certificate, `certificateChain[${index}]`, MAX_FIELD_LENGTH.certificate),
    );
    const status = policy.revocation ? await policy.revocation.attestationSnapshot(this.requireStore(), this.now()) : undefined;
    const attested = await verifyKeyAttestation({
      chain,
      roots: policy.roots,
      revokedSerials: status?.serials ?? new Set<string>(),
      nowMs: this.now(),
      clockSkewMs: this.clockSkewSeconds * 1000,
    });
    // Compared as points, so a different but equivalent encoding of the same key still matches.
    if (!equalBytes(ecPointFromSpki(attested.publicKey), ecPointFromSpki(publicKey))) {
      throw new AppCheckError('attestation_rejected', 'certificateChain certifies a different key than publicKey');
    }
    const packageName = acceptKeyDescription(attested, challenge, candidates, this.requireAndroid(), policy);
    if (policy.requireRemoteProvisioning && attested.provisioning !== 'remote') {
      throw new AppCheckError('attestation_rejected', 'attestation key is factory-provisioned, and only RKP is accepted');
    }
    return { attested, packageName, status };
  }

  /** Issues a token for `subject`, in the form exchanges answer with. */
  private async issueToken(subject: TokenSubject, nowSeconds: number): Promise<ExchangeResponse> {
    const { token, expiresAt } = await this.tokens.issue(subject, nowSeconds);
    return { token, expiresIn: expiresAt - nowSeconds, expiresAt };
  }

  /** Runs one exchange: normalises its errors and reports the outcome through `onEvent`. */
  private async exchange(
    route: AppCheckRoute,
    platform: Platform | undefined,
    action: () => Promise<{ response: ExchangeResponse; event: Partial<AppCheckEvent> }>,
  ): Promise<ExchangeResponse> {
    try {
      const { response, event } = await action();
      this.emit({ route, platform, ok: true, ...event });
      return response;
    } catch (error) {
      let known: AppCheckError;
      if (isAppCheckError(error)) {
        known = error;
      } else if (error instanceof AttestationError) {
        known = new AppCheckError(route.endsWith('/assert') ? 'assertion_rejected' : 'attestation_rejected', error.message);
      } else {
        known = new AppCheckError('internal_error', error instanceof Error ? error.message : String(error), { cause: error });
      }
      this.emit({ route, platform, ok: false, code: known.code, reason: known.message, error });
      throw known;
    }
  }

  /**
   * Runs the checks of one API request and reports the outcome through `onEvent`. A failure
   * is thrown as it is when enforced; in log-only mode, every failure, the server's own
   * included (a store that is down, say), resolves unverified, so the mode never blocks.
   */
  private async checked(
    method: unknown,
    path: unknown,
    override: boolean | undefined,
    run: (seen: (caller: VerifiedAppToken) => void) => Promise<VerifiedAppToken>,
  ): Promise<RequestCheckResult> {
    const enforced = override === undefined || override === null ? this.enforce : enforceOption(override);
    const request = {
      route: 'request' as const,
      enforced,
      method: typeof method === 'string' ? method.toUpperCase() : undefined,
      path: typeof path === 'string' ? path.split('?')[0] : undefined,
    };
    // The token, once valid: for the event when the proof then fails.
    const token: { caller?: VerifiedAppToken } = {};
    try {
      const caller = await run((seen) => (token.caller = seen));
      this.emit({ ...request, ok: true, platform: caller.platform, appId: caller.appId, deviceId: caller.deviceId });
      return { verified: true, caller };
    } catch (error) {
      const known = isAppCheckError(error)
        ? error
        : new AppCheckError('internal_error', error instanceof Error ? error.message : String(error), { cause: error });
      const { platform, appId, deviceId } = token.caller ?? {};
      this.emit({ ...request, ok: false, code: known.code, reason: known.message, error, platform, appId, deviceId });
      if (enforced) throw error;
      return { verified: false, error: known };
    }
  }

  /**
   * Passes an outcome to `onEvent`; without a listener, logs the failures and warnings an
   * operator must see, and in log-only mode each request let through.
   */
  private emit(event: AppCheckEvent): void {
    if (!this.onEvent) {
      const where = event.route === 'request' ? `request ${event.method ?? '?'} ${event.path ?? '?'}` : event.route;
      const letThrough = !event.ok && event.enforced === false ? ', let through unverified (log-only)' : '';
      // Unexpected failures must not disappear just because no listener is attached.
      if (event.code === 'internal_error' || event.code === 'misconfigured') {
        console.error(`[app-check] ${where} failed${letThrough}: ${event.reason}`, event.error);
      } else if (letThrough) {
        console.warn(`[app-check] ${where} failed${letThrough}: ${event.code}: ${event.reason}`);
      }
      if (event.warning) console.warn(`[app-check] ${where}: ${event.warning}`);
      return;
    }
    try {
      const returned: unknown = this.onEvent(event);
      // An async listener that rejects must not become an unhandled rejection either.
      if (returned instanceof Promise) returned.catch(() => {});
    } catch {
      // a broken listener must not fail the exchange or the request
    }
  }
}

/** A `proofHosts` entry in canonical form: a host with, at most, a port a request could be sent to. */
function isProofHost(host: string): boolean {
  const match = HOST_PATTERN.exec(host);
  return match !== null && (match[6] === undefined || Number(match[6]) <= 65_535);
}

/** `enforce`, in the configuration or a call: true when unset, and nothing but a boolean otherwise. */
function enforceOption(value: unknown): boolean {
  return flag(value, 'enforce', true);
}

/** A boolean option: `fallback` when unset (`undefined` or `null`), and nothing but a boolean otherwise. */
function flag(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined || value === null) return fallback;
  // A string such as "false" from an env var must not be read either way.
  if (typeof value !== 'boolean') throw new AppCheckError('misconfigured', `${name} must be true or false`);
  return value;
}

/** A duration option: its default when unset, otherwise a whole number of seconds no smaller than `minimum`. */
function seconds(value: number | undefined, fallback: number, name: string, minimum = 1): number {
  if (value === undefined) return fallback;
  // Whole seconds: timestamps in challenges, tokens and proofs are integers.
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) {
    throw new AppCheckError('misconfigured', `${name} must be a whole number of seconds, at least ${minimum}`);
  }
  return value;
}

/** A required, non-empty string field of at most `maxLength` characters. */
function text(fields: Record<string, unknown>, name: string, maxLength: number): string {
  const value = fields[name];
  if (typeof value !== 'string' || value === '') throw new AppCheckError('invalid_request', `${name} is required`);
  if (value.length > maxLength) throw new AppCheckError('invalid_request', `${name} is too long`);
  return value;
}

/** A `certificateChain` field: at most 8 strings of at most 8192 characters each. */
function certificateList(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 8 || value.some((item) => typeof item !== 'string' || item.length > MAX_FIELD_LENGTH.certificate)) {
    throw new AppCheckError('invalid_request', 'certificateChain must be an array of base64 certificates');
  }
  return value as string[];
}

/** The form a device key takes inside a token: base64url of the uncompressed P-256 point. */
function proofKeyOf(spki: Uint8Array): string {
  return base64UrlEncode(ecPointFromSpki(spki));
}

/** A required base64 (or base64url) field of at most `maxLength` characters, decoded. */
function decodeField(value: unknown, name: string, maxLength: number): Uint8Array {
  if (typeof value !== 'string' || value === '') throw new AppCheckError('invalid_request', `${name} is required`);
  if (value.length > maxLength) throw new AppCheckError('invalid_request', `${name} is too long`);
  try {
    return base64Decode(value);
  } catch {
    throw new AppCheckError('invalid_request', `${name} is not valid base64`);
  }
}

/** Validates `android.keyAttestation` and applies its defaults. */
function resolveKeyAttestation(config: KeyAttestationConfig): ResolvedKeyAttestation {
  section(config, 'android.keyAttestation');
  const roots = parseRoots(config.rootCertificates, 'android.keyAttestation.rootCertificates');
  const boot = resolveBootPolicy(config, 'android.keyAttestation');
  const minPatchLevel = config.minPatchLevel;
  if (minPatchLevel !== undefined && !(Number.isInteger(minPatchLevel) && /^(19|20)\d\d(0[1-9]|1[0-2])$/.test(String(minPatchLevel)))) {
    throw new AppCheckError('misconfigured', 'android.keyAttestation.minPatchLevel must be a YYYYMM number, e.g. 202501');
  }
  return {
    roots,
    ...boot,
    requireStrongBox: flag(config.requireStrongBox, 'android.keyAttestation.requireStrongBox', false),
    requireRemoteProvisioning: flag(config.requireRemoteProvisioning, 'android.keyAttestation.requireRemoteProvisioning', false),
    minPatchLevel,
    reattestAfterSeconds: seconds(config.reattestAfterSeconds, 30 * DAY_SECONDS, 'android.keyAttestation.reattestAfterSeconds'),
    revocation: revocationList(config.revocationList, 'android.keyAttestation.revocationList'),
    check: hook(config.checkAttestation, 'android.keyAttestation.checkAttestation'),
  };
}

/** A SHA-256 digest from the configuration: hex (colons and spaces allowed) or base64. */
function decodeDigest(value: string, name: string): Uint8Array {
  const hex = value.replace(/[:\s]/g, '');
  if (/^[0-9a-fA-F]{64}$/.test(hex)) {
    return Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
  }
  let bytes: Uint8Array | undefined;
  try {
    bytes = base64Decode(value);
  } catch {
    // reported below
  }
  if (!bytes || bytes.length !== 32) {
    throw new AppCheckError('misconfigured', `${name} entries must be SHA-256 digests (hex or base64)`);
  }
  return bytes;
}

/**
 * Why a registered Android key no longer meets the configured policy, or `undefined`.
 * Attestation checked the device once; this re-applies whatever has been tightened since:
 * a removed signing certificate, narrower `bootStates`, `requireStrongBox`,
 * `requireRemoteProvisioning`, a higher `minPatchLevel`.
 * (`checkAttestation` needs the full attestation and only runs when a key is attested.)
 */
function keyAttestationPolicyDrift(
  record: AndroidKeyRecord,
  android: ResolvedAndroid,
  policy: ResolvedKeyAttestation,
): string | undefined {
  if (!record.sig || !record.boot) return 'device key was registered without the attested policy fields';
  if (!record.sig.some((digest) => android.acceptedDigests.has(digest))) {
    return 'app signing certificate is no longer accepted';
  }
  if (!policy.bootStates.includes(record.boot)) return `verified boot state ${record.boot} is no longer accepted`;
  if (record.boot === 'self-signed' && !(record.bk !== undefined && policy.acceptedBootKeys.has(record.bk))) {
    return 'self-signed OS boot key is no longer accepted';
  }
  // Without the chain's serials a later revocation could not be noticed.
  if (policy.revocation && !record.rv) return 'device key was registered without its certificate serials';
  if (policy.requireStrongBox && record.sb !== 1) return 'device key is not in StrongBox, which is now required';
  if (policy.requireRemoteProvisioning && record.rkp !== 1) {
    return 'device key was not certified through Remote Key Provisioning, which is now required';
  }
  if (policy.minPatchLevel !== undefined && !(record.pl !== undefined && record.pl >= policy.minPatchLevel)) {
    return `security patch level ${record.pl ?? 'unknown'} is no longer accepted`;
  }
  return undefined;
}

/** Why a key registered through Play Integrity no longer meets the configured policy, or `undefined`. */
function playIntegrityPolicyDrift(
  record: AndroidKeyRecord,
  android: ResolvedAndroid,
  integrity: ResolvedPlayIntegrity,
): string | undefined {
  if (!record.sig || !record.dv || !record.ar) return 'device key was registered without the verdict fields';
  // An UNEVALUATED app verdict carries no digests; the policy refuses those anyway.
  if (!record.sig.some((digest) => android.acceptedDigests.has(digest))) return 'app signing certificate is no longer accepted';
  if (!integrity.appRecognition.includes(record.ar)) return `app recognition verdict ${record.ar} is no longer accepted`;
  if (!integrity.deviceIntegrity.some((label) => record.dv!.includes(label))) return 'device integrity is no longer accepted';
  if (integrity.requireLicensed && record.lic !== 1) return 'app licensing is now required';
  if (integrity.playProtect && !(record.pp !== undefined && integrity.playProtect.includes(record.pp))) {
    return `Play Protect verdict ${record.pp ?? 'missing'} is no longer accepted`;
  }
  const hardware = integrity.hardwareKey;
  if (hardware) {
    if (record.hw !== 1 || !record.boot) return 'device key was registered without its certificate chain, which is now required';
    if (!hardware.bootStates.includes(record.boot)) return `verified boot state ${record.boot} is no longer accepted`;
    if (record.boot === 'self-signed' && !(record.bk !== undefined && hardware.acceptedBootKeys.has(record.bk))) {
      return 'self-signed OS boot key is no longer accepted';
    }
    if (hardware.revocation && !record.rv) return 'device key was registered without its certificate serials';
    if (hardware.requireStrongBox && record.sb !== 1) return 'device key is not in StrongBox, which is now required';
    if (hardware.requireRemoteProvisioning && record.rkp !== 1) {
      return 'device key was not certified through Remote Key Provisioning, which is now required';
    }
  }
  return undefined;
}

/**
 * Runs a `check…` hook. Documented as "return false or throw": both are a rejection,
 * not a server error. `subject` names what was rejected in the reason.
 */
async function runCheck(name: string, subject: string, check: () => boolean | Promise<boolean>): Promise<void> {
  let accepted: boolean;
  try {
    accepted = await check();
  } catch (error) {
    // A hook that calls out (to Apple, say) can answer `provider_unavailable` so the client retries.
    if (isAppCheckError(error)) throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new AppCheckError('attestation_rejected', `${subject} rejected by ${name}: ${reason}`, { cause: error });
  }
  if (!accepted) throw new AppCheckError('attestation_rejected', `${subject} rejected by ${name}`);
}

/** A function option (a `check…` hook, `onEvent`, `now`): a function, or unset. */
function hook<T extends (...args: never[]) => unknown>(value: T | undefined, name: string): T | undefined {
  if (value !== undefined && typeof value !== 'function') throw new AppCheckError('misconfigured', `${name} must be a function`);
  return value;
}

/** An option that groups others (`ios`, `android`, …): an object. */
function section(value: unknown, name: string): void {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new AppCheckError('misconfigured', `${name} must be an object`);
  }
}

/** A list option: an array of strings, or unset (undefined or null). */
function stringList(value: unknown, name: string): string[] | undefined {
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new AppCheckError('misconfigured', `${name} must be an array of strings`);
  }
  return value as string[];
}

/** `bundleId` or `packageName`: one identifier or several. Empty entries are dropped, as from a split env var. */
function appIdentifiers(value: unknown, name: string): string[] {
  const identifiers = (Array.isArray(value) ? value : [value]).filter((item) => item !== undefined && item !== null && item !== '');
  if (identifiers.some((item) => typeof item !== 'string' || !APP_IDENTIFIER_PATTERN.test(item))) {
    throw new AppCheckError('misconfigured', `${name} must be up to 255 letters, digits, '.', '_' or '-', e.g. "com.example.app"`);
  }
  return identifiers as string[];
}

/** The `store` option: unset, or an object with the methods of `AppCheckStore`. */
function resolveStore(store: AppCheckStore | null | undefined): AppCheckStore | undefined {
  if (store === undefined || store === null) return undefined;
  const methods = store as unknown as Record<string, unknown>;
  if (
    typeof store !== 'object' ||
    ['get', 'put', 'delete'].some((method) => typeof methods[method] !== 'function') ||
    (methods.add !== undefined && typeof methods.add !== 'function')
  ) {
    throw new AppCheckError('misconfigured', 'store must implement get, put and delete; add, when present, must be a function');
  }
  return store;
}

/** A `revocationList` option: `false` turns revocation checks off; otherwise the list, with optional overrides. */
function revocationList(value: unknown, name: string): RevocationList | undefined {
  if (value === false) return undefined;
  if (value !== undefined && (value === null || typeof value !== 'object')) {
    throw new AppCheckError('misconfigured', `${name} must be false or an object`);
  }
  const options = value as { fetch?: typeof fetch; url?: string } | undefined;
  // Over plain HTTP, anyone on the path could hand over an empty list.
  if (options?.url !== undefined && !(typeof options.url === 'string' && URL.parse(options.url)?.protocol === 'https:')) {
    throw new AppCheckError('misconfigured', `${name}.url must be an https URL`);
  }
  if (options?.fetch !== undefined && typeof options.fetch !== 'function') {
    throw new AppCheckError('misconfigured', `${name}.fetch must be a function`);
  }
  return new RevocationList(options);
}

/**
 * Applies the key, device and app policy to an attested key description, for each package
 * it may come from (the attestation names the package itself). Returns the accepted package.
 */
function acceptKeyDescription(
  attested: KeyAttestationResult,
  challenge: string,
  candidates: string[],
  android: ResolvedAndroid,
  policy: { bootStates: VerifiedBootState[]; selfSignedBootKeys: Uint8Array[]; requireStrongBox: boolean },
): string {
  let failure: string | undefined;
  for (const candidate of candidates) {
    const reason = evaluateKeyDescription(attested.keyDescription, {
      challenge: utf8(challenge),
      packageName: candidate,
      certificateDigests: android.certificateDigests,
      bootStates: policy.bootStates,
      requireStrongBox: policy.requireStrongBox,
      selfSignedBootKeys: policy.selfSignedBootKeys,
      chainSecurityLevel: attested.chainSecurityLevel,
    });
    if (reason === undefined) return candidate;
    failure ??= reason;
  }
  throw new AppCheckError('attestation_rejected', failure);
}

/** What a hardware attestation says about a key, stored to re-check it at each refresh. */
function hardwareRecordFields(attested: KeyAttestationResult): Pick<AndroidKeyRecord, 'boot' | 'sb' | 'bk' | 'rv' | 'rkp'> {
  const rootOfTrust = attested.keyDescription.hardwareEnforced.rootOfTrust;
  return {
    boot: rootOfTrust?.verifiedBootState,
    // Policy evaluation already made sure a StrongBox claim is backed by the chain.
    sb: attested.keyDescription.keyMintSecurityLevel === 'strongbox' ? 1 : undefined,
    bk: rootOfTrust?.verifiedBootState === 'self-signed' ? base64UrlEncode(rootOfTrust.verifiedBootKey) : undefined,
    rv: attested.chainSerials,
    rkp: attested.provisioning === 'remote' ? 1 : undefined,
  };
}

/**
 * Proof of possession at attestation: `signature` is the challenge signed by the P-256
 * key `spki`, which the reasons call `name`.
 */
async function verifyChallengeSignature(spki: Uint8Array, signature: Uint8Array, challenge: string, name: string): Promise<void> {
  let key: CryptoKey;
  try {
    // Uncompressed: tokens carry the point as it is, and request proofs are checked against it.
    checkP256Point(ecPointFromSpki(spki));
    key = await importEcPublicKey(spki, 'P-256');
  } catch {
    throw new AppCheckError('invalid_request', `${name} must be an uncompressed P-256 key`);
  }
  if (!(await verifyEcdsa(key, 'SHA-256', signature, utf8(challenge)))) {
    throw new AppCheckError('attestation_rejected', `signature does not match ${name}`);
  }
}

/** Validates `android.playIntegrity.hardwareKey` and applies its defaults. */
function resolveHardwareKey(config: PlayIntegrityHardwareKeyConfig): ResolvedHardwareKey {
  const name = 'android.playIntegrity.hardwareKey';
  if (config === null || typeof config !== 'object') throw new AppCheckError('misconfigured', `${name} must be an object`);
  return {
    roots: parseRoots(config.rootCertificates, `${name}.rootCertificates`),
    ...resolveBootPolicy(config, name),
    requireStrongBox: flag(config.requireStrongBox, `${name}.requireStrongBox`, false),
    requireRemoteProvisioning: flag(config.requireRemoteProvisioning, `${name}.requireRemoteProvisioning`, false),
    revocation: revocationList(config.revocationList, `${name}.revocationList`),
  };
}

/** The boot state policy both hardware attestation configurations share. */
function resolveBootPolicy(
  config: { bootStates?: VerifiedBootState[]; selfSignedBootKeys?: string[] },
  name: string,
): { bootStates: VerifiedBootState[]; selfSignedBootKeys: Uint8Array[]; acceptedBootKeys: Set<string> } {
  const bootStates = config.bootStates ?? ['verified'];
  // 'failed' means the OS did not pass verified boot: nothing it reports can be trusted.
  const accepted: readonly VerifiedBootState[] = BOOT_STATES.filter((state) => state !== 'failed');
  if (!Array.isArray(bootStates) || bootStates.length === 0 || bootStates.some((state) => !accepted.includes(state))) {
    throw new AppCheckError('misconfigured', `${name}.bootStates accepts ${accepted.join(', ')}`);
  }
  const selfSignedBootKeys = (stringList(config.selfSignedBootKeys, `${name}.selfSignedBootKeys`) ?? []).map((key) =>
    decodeDigest(key, `${name}.selfSignedBootKeys`),
  );
  if (bootStates.includes('self-signed') && selfSignedBootKeys.length === 0) {
    throw new AppCheckError(
      'misconfigured',
      `${name}.bootStates includes 'self-signed': list the accepted OS signing keys in selfSignedBootKeys`,
    );
  }
  return { bootStates, selfSignedBootKeys, acceptedBootKeys: new Set(selfSignedBootKeys.map(base64UrlEncode)) };
}

/** The configured trust anchors, or else Google's hardware attestation roots. */
function parseRoots(anchors: Array<string | Uint8Array> | undefined, name: string): Certificate[] {
  try {
    return (anchors ?? GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM).map((anchor) =>
      parseCertificate(typeof anchor === 'string' ? pemToDer(anchor) : anchor),
    );
  } catch (error) {
    throw new AppCheckError('misconfigured', `${name} could not be parsed`, { cause: error });
  }
}

/** An ECDSA P-256 signature as java.security.Signature produces it (DER), or raw r||s. */
function parseEcdsaSignature(bytes: Uint8Array): Uint8Array {
  try {
    return ecdsaDerToRaw(bytes, 32);
  } catch {
    if (bytes.length !== 64) throw new AppCheckError('invalid_request', 'signature is malformed');
    return bytes;
  }
}

/** A stored JSON record; `undefined` when there is none or it is unreadable. */
function parseRecord<T>(value: string | null): T | undefined {
  if (!value) return undefined;
  try {
    const parsed = JSON.parse(value);
    return parsed !== null && typeof parsed === 'object' ? (parsed as T) : undefined;
  } catch {
    return undefined;
  }
}

/** An exchange request body as UTF-8 text; `invalid_request` past `limit` bytes. */
async function readBody(request: Request, limit: number): Promise<string> {
  return utf8Decode(await readBytes(request, limit, () => new AppCheckError('invalid_request', 'body is too large')));
}

function payloadTooLarge(): AppCheckError {
  return new AppCheckError('payload_too_large', 'request body exceeds maxBodyBytes');
}

/** The `maxBodyBytes` option of `verifyRequest`, validated. */
function maxBodyBytes(value: number | undefined): number {
  if (value === undefined) return DEFAULT_MAX_PROOF_BODY_BYTES;
  if (!Number.isInteger(value) || value < 0) throw new AppCheckError('misconfigured', 'maxBodyBytes must be a non-negative integer');
  return value;
}

/** Reports a status list that has not been refreshed for days, though it is still being used. */
function staleWarning(status: RevocationSnapshot | undefined, nowMs: number): string | undefined {
  if (!status?.stale) return undefined;
  if (status.fetchedAt !== undefined && nowMs - status.fetchedAt < REVOCATION_STALE_WARNING_MS) return undefined;
  const age = status.fetchedAt === undefined ? 'an unknown time' : `${Math.floor((nowMs - status.fetchedAt) / 3_600_000)} hours`;
  return `attestation status list could not be refreshed and is ${age} old`;
}

/** An `AppCheckHttpResult` as a Web `Response` with a JSON body. */
function toResponse(result: AppCheckHttpResult): Response {
  return new Response(JSON.stringify(result.body), {
    status: result.status,
    headers: { ...result.headers, 'content-type': 'application/json; charset=utf-8' },
  });
}
