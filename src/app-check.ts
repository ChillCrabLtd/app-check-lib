import {
  anySerialRevoked,
  evaluateKeyDescription,
  verifyKeyAttestation,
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
import { verifyAssertion } from './apple/assertion';
import { AttestationError, verifyAttestation } from './apple/attestation';
import { APPLE_APP_ATTEST_ROOT_CA_PEM } from './apple/root-ca';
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
  IosConfig,
  KeyAttestationConfig,
  PlayIntegrityConfig,
} from './config';
import { AppCheckError, isAppCheckError } from './errors';
import { verifyProof, type ProofInput } from './proof';
import type { AppCheckStore } from './store';
import { TokenService, type Platform, type TokenSubject, type VerifiedAppToken } from './token';
import { base64Decode, base64UrlEncode, equalBytes, pemToDer, utf8, utf8Decode } from './util/bytes';
import { readBytes } from './util/body';
import { HmacKeyRing, importEcPublicKey, sha256, verifyEcdsa } from './util/crypto';
import { ecdsaDerToRaw } from './util/der';
import { ecPointFromSpki, parseCertificate, type Certificate } from './util/x509';

const DAY_SECONDS = 86_400;
const MIN_SECRET_LENGTH = 32;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_DEBUG_TOKEN_LENGTH = 256;
/** Default cap on a body read to check a request proof's digest. */
const DEFAULT_MAX_PROOF_BODY_BYTES = 8 * 1024 * 1024;
/** How old an Android attestation status list may get before exchanges report it. */
const REVOCATION_STALE_WARNING_MS = 3 * DAY_SECONDS * 1000;
const ROUTES: readonly AppCheckRoute[] = [
  'challenge',
  'ios/attest',
  'ios/assert',
  'android/play-integrity',
  'android/key-attestation',
  'android/assert',
  'debug',
];
const RESPONSE_HEADERS = { 'cache-control': 'no-store' };

export interface IosAttestInput {
  /** Key identifier from `DCAppAttestService.generateKey()` (base64). */
  keyId: string;
  challenge: string;
  /** Attestation object from `attestKey`, base64-encoded. */
  attestation: string;
}

export interface IosAssertInput {
  keyId: string;
  challenge: string;
  /** Assertion object from `generateAssertion`, base64-encoded. */
  assertion: string;
}

export interface AndroidPlayIntegrityInput {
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
  /** Which of the configured packages the app is. Required with `googleApi` when several are configured. */
  packageName?: string;
}

export interface AndroidKeyAttestationInput {
  challenge: string;
  /**
   * The certificate chain of a Keystore key generated with the challenge as its
   * attestation challenge (`KeyStore.getCertificateChain`), leaf first, each base64 DER.
   * The attested key becomes the device key.
   */
  certificateChain: string[];
  /** Optional: restrict the attestation to this one of the configured packages. */
  packageName?: string;
}

export interface AndroidAssertInput {
  /** The `keyId` returned by `android/play-integrity` or `android/key-attestation`. */
  keyId: string;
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
  /** Verifies an app check token. One HMAC, no I/O; throws `AppCheckError` when invalid. */
  verifyToken(token: string | null | undefined): Promise<VerifiedAppToken>;
  /**
   * Verifies that a request was signed by the device key a token is bound to, so a
   * token lifted from a device can't be used elsewhere. One signature check, no I/O.
   * Debug tokens have no device key and pass without a proof.
   */
  verifyProof(token: VerifiedAppToken, input: ProofInput): Promise<void>;
  /** Verifies the token and, unless `requireProof` is false, the request proof of a Web `Request`. */
  verifyRequest(request: Request, options?: VerifyRequestOptions): Promise<VerifiedAppToken>;
  /** Framework-neutral entry point: route name plus parsed JSON body in, status and JSON body out. */
  handle(route: string, body: unknown): Promise<AppCheckHttpResult>;
  /** Like `handle`, for a Web `Request` whose route the caller already matched. */
  handleRequest(route: string, request: Request): Promise<Response>;
  /** Web-standard handler serving all exchange routes under `basePath` (or matched by path suffix). */
  fetch(request: Request, options?: { basePath?: string }): Promise<Response>;
  /** Maps any thrown value to the HTTP error this library would send for it. */
  errorResult(error: unknown): AppCheckHttpResult;
}

interface IosKeyRecord {
  /** SubjectPublicKeyInfo, base64url. */
  pk: string;
  /** Last accepted assertion counter. */
  c: number;
  /** Attested at, unix seconds. */
  at: number;
  app: string;
  dev?: 1;
  /** Launch validation category at attestation, when the OS reported one. */
  vc?: number;
}

interface AndroidKeyRecord {
  pk: string;
  at: number;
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

interface ResolvedIos {
  appIds: string[];
  allowDevelopment: boolean;
  keyTtlSeconds: number;
  reattestAfterSeconds?: number;
  allowedValidationCategories?: number[];
  root: Certificate;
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
}

interface ResolvedAndroid {
  packageNames: string[];
  certificateDigests: Uint8Array[];
  /** The same digests, base64url, to compare with the ones stored in key records. */
  acceptedDigests: Set<string>;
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
  revocation?: RevocationList;
  check?: (description: KeyDescription, context: AndroidAttestationContext) => boolean | Promise<boolean>;
}

export function createAppCheck(config: AppCheckConfig): AppCheck {
  return new AppCheckService(config);
}

class AppCheckService implements AppCheck {
  private readonly store?: AppCheckStore;
  private readonly challenges: ChallengeService;
  private readonly tokens: TokenService;
  private readonly ios?: ResolvedIos;
  private readonly android?: ResolvedAndroid;
  private readonly debugTokens: string[];
  private debugDigests?: Uint8Array[];
  private readonly tokenTtlSeconds: number;
  private readonly challengeTtlSeconds: number;
  private readonly clockSkewSeconds: number;
  private readonly proofMaxAgeSeconds: number;
  private readonly oneTimeChallenges: boolean;
  private readonly exposeErrorDetails: boolean;
  private readonly onEvent?: (event: AppCheckEvent) => void;
  private readonly now: () => number;

  constructor(config: AppCheckConfig) {
    const secrets = (Array.isArray(config.secret) ? config.secret : [config.secret]).filter(
      (secret) => secret !== undefined && secret !== '',
    );
    if (secrets.length === 0) throw new AppCheckError('misconfigured', 'secret is required');
    if (secrets.some((secret) => typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH)) {
      throw new AppCheckError('misconfigured', `secret must be at least ${MIN_SECRET_LENGTH} characters`);
    }

    this.store = config.store;
    this.tokenTtlSeconds = seconds(config.tokenTtlSeconds, 3600, 'tokenTtlSeconds');
    this.challengeTtlSeconds = seconds(config.challengeTtlSeconds, 300, 'challengeTtlSeconds');
    this.clockSkewSeconds = seconds(config.clockSkewSeconds, 60, 'clockSkewSeconds', 0);
    this.proofMaxAgeSeconds = seconds(config.proofMaxAgeSeconds, 300, 'proofMaxAgeSeconds');
    this.oneTimeChallenges = config.oneTimeChallenges ?? false;
    this.exposeErrorDetails = config.exposeErrorDetails ?? false;
    this.onEvent = config.onEvent;
    this.now = config.now ?? Date.now;
    if (this.oneTimeChallenges && !this.store) {
      throw new AppCheckError('misconfigured', 'oneTimeChallenges requires a store');
    }

    // Entries are trimmed and empties dropped so the list can come straight from a split env var.
    this.debugTokens = (config.debugTokens ?? []).map((token) => String(token).trim()).filter(Boolean);
    if (this.debugTokens.some((token) => token.length < MIN_SECRET_LENGTH || token.length > MAX_DEBUG_TOKEN_LENGTH)) {
      throw new AppCheckError(
        'misconfigured',
        `debugTokens entries must be ${MIN_SECRET_LENGTH} to ${MAX_DEBUG_TOKEN_LENGTH} characters`,
      );
    }

    if (config.ios) this.ios = this.resolveIos(config.ios);
    if (config.android) this.android = this.resolveAndroid(config.android);

    const keys = new HmacKeyRing(secrets);
    this.challenges = new ChallengeService(keys, this.challengeTtlSeconds);
    this.tokens = new TokenService(
      keys,
      config.issuer ?? 'app-check',
      this.tokenTtlSeconds,
      this.clockSkewSeconds,
      this.debugTokens.length > 0,
      config.acceptDevelopmentTokens ?? this.ios?.allowDevelopment ?? false,
    );

    this.fetch = this.fetch.bind(this);
  }

  private resolveIos(ios: IosConfig): ResolvedIos {
    if (!this.store) throw new AppCheckError('misconfigured', 'ios requires a store for device keys');
    const bundleIds = (Array.isArray(ios.bundleId) ? ios.bundleId : [ios.bundleId]).filter(Boolean);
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
    return {
      appIds: bundleIds.map((bundleId) => `${ios.teamId}.${bundleId}`),
      allowDevelopment: ios.allowDevelopment ?? false,
      keyTtlSeconds: seconds(ios.keyTtlSeconds, 90 * DAY_SECONDS, 'ios.keyTtlSeconds'),
      reattestAfterSeconds:
        ios.reattestAfterSeconds === undefined ? undefined : seconds(ios.reattestAfterSeconds, 0, 'ios.reattestAfterSeconds'),
      allowedValidationCategories: ios.allowedValidationCategories,
      root,
    };
  }

  private resolveAndroid(android: AndroidConfig): ResolvedAndroid {
    if (!this.store) throw new AppCheckError('misconfigured', 'android requires a store for device keys');
    const packageNames = (Array.isArray(android.packageName) ? android.packageName : [android.packageName]).filter(
      Boolean,
    );
    if (packageNames.length === 0) throw new AppCheckError('misconfigured', 'android.packageName is required');
    // The signing certificate is the only thing that tells the genuine app from a repackaged one.
    const certificateDigests = (android.certificateSha256Digests ?? []).map((digest) =>
      decodeDigest(digest, 'android.certificateSha256Digests'),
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

  private resolvePlayIntegrity(config: PlayIntegrityConfig): ResolvedPlayIntegrity {
    if (Boolean(config.responseKeys) === Boolean(config.googleApi)) {
      throw new AppCheckError('misconfigured', 'android.playIntegrity needs exactly one of responseKeys and googleApi');
    }
    const appRecognition: AppRecognitionVerdict[] = config.appRecognition ?? ['PLAY_RECOGNIZED'];
    const deviceIntegrity = config.deviceIntegrity ?? ['MEETS_DEVICE_INTEGRITY'];
    // UNEVALUATED means Play checked nothing about the app, not even its signing certificate.
    if (appRecognition.length === 0 || appRecognition.some((verdict) => verdict === 'UNEVALUATED' || !APP_RECOGNITION_VERDICTS.includes(verdict))) {
      throw new AppCheckError('misconfigured', "android.playIntegrity.appRecognition accepts 'PLAY_RECOGNIZED' and 'UNRECOGNIZED_VERSION'");
    }
    if (deviceIntegrity.length === 0 || deviceIntegrity.some((label) => !DEVICE_RECOGNITION_LABELS.includes(label))) {
      throw new AppCheckError('misconfigured', `android.playIntegrity.deviceIntegrity accepts ${DEVICE_RECOGNITION_LABELS.join(', ')}`);
    }
    if (config.playProtect && config.playProtect.some((verdict) => !PLAY_PROTECT_VERDICTS.includes(verdict))) {
      throw new AppCheckError('misconfigured', `android.playIntegrity.playProtect accepts ${PLAY_PROTECT_VERDICTS.join(', ')}`);
    }
    return {
      decoder: config.responseKeys
        ? new LocalIntegrityDecoder(config.responseKeys)
        : new GoogleIntegrityDecoder(config.googleApi!, this.now),
      needsPackageName: !config.responseKeys,
      appRecognition,
      deviceIntegrity,
      requireLicensed: config.requireLicensed ?? false,
      playProtect: config.playProtect,
      allowTestResponses: config.allowTestResponses ?? false,
      reattestAfterSeconds: seconds(config.reattestAfterSeconds, 7 * DAY_SECONDS, 'android.playIntegrity.reattestAfterSeconds'),
      check: config.checkVerdict,
    };
  }

  // ---------------------------------------------------------------- exchanges

  async createChallenge(): Promise<ChallengeResponse> {
    const { challenge } = await this.challenges.issue(this.nowSeconds());
    return { challenge, expiresIn: this.challengeTtlSeconds };
  }

  attestIos(input: IosAttestInput): Promise<ExchangeResponse> {
    return this.exchange('ios/attest', 'ios', async () => {
      const ios = this.requireIos();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const keyId = decodeField(input.keyId, 'keyId');
      if (keyId.length !== 32) throw new AppCheckError('invalid_request', 'keyId must be 32 bytes');

      const attested = await verifyAttestation({
        attestation: decodeField(input.attestation, 'attestation'),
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
      await this.consumeChallenge(challenge, now);

      const deviceId = `ios:${base64UrlEncode(keyId)}`;
      const development = attested.environment === 'development';
      // A key can only be attested once on the device, so an existing record means this is a
      // retry of the same attestation. Keep the record: overwriting would reset its counter.
      if ((await store.get(deviceId)) === null) {
        const record: IosKeyRecord = {
          pk: base64UrlEncode(attested.publicKey),
          c: 0,
          at: now,
          app: attested.appId,
          dev: development ? 1 : undefined,
          vc: category,
        };
        await store.put(deviceId, JSON.stringify(record), { ttlSeconds: ios.keyTtlSeconds });
      }
      return {
        response: await this.issueToken(
          { platform: 'ios', appId: attested.appId, deviceId, proofKey: proofKeyOf(attested.publicKey), development },
          now,
        ),
        event: { deviceId, appId: attested.appId, extensions: attested.extensions },
      };
    });
  }

  assertIos(input: IosAssertInput): Promise<ExchangeResponse> {
    return this.exchange('ios/assert', 'ios', async () => {
      const ios = this.requireIos();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const deviceId = `ios:${base64UrlEncode(decodeField(input.keyId, 'keyId'))}`;

      const record = parseRecord<IosKeyRecord>(await store.get(deviceId));
      const development = record?.dev === 1;
      const categories = ios.allowedValidationCategories;
      // Also covers config changes since attestation: a removed bundle ID, a development
      // key after allowDevelopment was switched off, or a narrower set of validation categories.
      if (
        !record ||
        !ios.appIds.includes(record.app) ||
        (development && !ios.allowDevelopment) ||
        (categories && (record.vc === undefined || !categories.includes(record.vc)))
      ) {
        throw new AppCheckError('unknown_key', 'no usable App Attest key is registered under this keyId');
      }
      if (ios.reattestAfterSeconds !== undefined && !(now - record.at < ios.reattestAfterSeconds)) {
        throw new AppCheckError('reattestation_required', 'App Attest key is due for a new attestation');
      }

      const asserted = await verifyAssertion({
        assertion: decodeField(input.assertion, 'assertion'),
        clientDataHash: await sha256(utf8(input.challenge)),
        publicKey: base64Decode(record.pk),
        appId: record.app,
        previousCounter: record.c,
      });
      await this.consumeChallenge(challenge, now);
      // Persisting the counter also slides the key's expiry forward.
      await store.put(deviceId, JSON.stringify({ ...record, c: asserted.counter }), { ttlSeconds: ios.keyTtlSeconds });

      return {
        response: await this.issueToken(
          { platform: 'ios', appId: record.app, deviceId, proofKey: proofKeyOf(base64Decode(record.pk)), development },
          now,
        ),
        event: { deviceId, appId: record.app, extensions: asserted.extensions },
      };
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
      const chain = certificates.map((certificate, index) => decodeField(certificate, `certificateChain[${index}]`));

      // Offline apart from the status list, a static file refreshed about once a day.
      const status = policy.revocation ? await policy.revocation.snapshot(store, this.now()) : undefined;
      const attested = await verifyKeyAttestation({
        chain,
        roots: policy.roots,
        revokedSerials: status?.serials ?? new Set<string>(),
        nowMs: this.now(),
        clockSkewMs: this.clockSkewSeconds * 1000,
      });
      // The attestation names the package itself; accept it when it is one of ours.
      let packageName: string | undefined;
      let failure: string | undefined;
      for (const candidate of candidates) {
        const reason = evaluateKeyDescription(attested.keyDescription, {
          challenge: utf8(input.challenge),
          packageName: candidate,
          certificateDigests: android.certificateDigests,
          bootStates: policy.bootStates,
          requireStrongBox: policy.requireStrongBox,
          selfSignedBootKeys: policy.selfSignedBootKeys,
          chainSecurityLevel: attested.chainSecurityLevel,
        });
        if (reason === undefined) {
          packageName = candidate;
          break;
        }
        failure ??= reason;
      }
      if (packageName === undefined) throw new AppCheckError('attestation_rejected', failure);
      const description = attested.keyDescription;
      if (policy.requireRemoteProvisioning && attested.provisioning !== 'remote') {
        throw new AppCheckError('attestation_rejected', 'attestation key is factory-provisioned, and only RKP is accepted');
      }
      const patchLevel = description.hardwareEnforced.osPatchLevel;
      if (policy.minPatchLevel !== undefined && !(patchLevel !== undefined && patchLevel >= policy.minPatchLevel)) {
        throw new AppCheckError('attestation_rejected', `security patch level ${patchLevel ?? 'missing'} is too old`);
      }
      if (policy.check) {
        // Documented as "return false or throw": both are a rejection, not a server error.
        let accepted: boolean;
        try {
          accepted = await policy.check(description, {
            packageName,
            provisioning: attested.provisioning,
            chainSerials: [...attested.chainSerials],
          });
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);
          throw new AppCheckError('attestation_rejected', `attestation rejected by checkAttestation: ${reason}`, {
            cause: error,
          });
        }
        if (!accepted) throw new AppCheckError('attestation_rejected', 'attestation rejected by checkAttestation');
      }
      await this.consumeChallenge(challenge, now);

      const keyId = base64UrlEncode(await sha256(attested.publicKey));
      const deviceId = `android:${keyId}`;
      // What the policy checked, so later refreshes can be held to a policy tightened since,
      // and to revocations published since.
      const record: AndroidKeyRecord = {
        pk: base64UrlEncode(attested.publicKey),
        at: now,
        app: packageName,
        sig: description.softwareEnforced.attestationApplicationId?.signatureDigests.map(base64UrlEncode) ?? [],
        boot: description.hardwareEnforced.rootOfTrust?.verifiedBootState,
        // Policy evaluation already made sure a StrongBox claim is backed by the chain.
        sb: description.keyMintSecurityLevel === 'strongbox' ? 1 : undefined,
        bk:
          description.hardwareEnforced.rootOfTrust?.verifiedBootState === 'self-signed'
            ? base64UrlEncode(description.hardwareEnforced.rootOfTrust.verifiedBootKey)
            : undefined,
        rv: attested.chainSerials,
        rkp: attested.provisioning === 'remote' ? 1 : undefined,
        pl: patchLevel,
      };
      // The record expires when the key is due for re-attestation.
      await store.put(deviceId, JSON.stringify(record), { ttlSeconds: policy.reattestAfterSeconds });

      const response = await this.issueToken(
        { platform: 'android', appId: packageName, deviceId, proofKey: proofKeyOf(attested.publicKey), development: false },
        now,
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

      // The device key must be a P-256 key, and the caller must hold it.
      const publicKey = decodeField(input.publicKey, 'publicKey');
      let key: CryptoKey;
      try {
        ecPointFromSpki(publicKey);
        key = await importEcPublicKey(publicKey, 'P-256');
      } catch {
        throw new AppCheckError('invalid_request', 'publicKey must be a P-256 SubjectPublicKeyInfo');
      }
      const signature = parseEcdsaSignature(decodeField(input.signature, 'signature'));
      if (!(await verifyEcdsa(key, 'SHA-256', signature, utf8(input.challenge)))) {
        throw new AppCheckError('attestation_rejected', 'signature does not match publicKey');
      }

      const packageName =
        input.packageName ?? (android.packageNames.length === 1 || !integrity.needsPackageName ? android.packageNames[0] : undefined);
      const verdict = await integrity.decoder.decode(input.integrityToken, packageName);
      const reason = evaluateIntegrityVerdict(verdict, {
        packageNames: input.packageName === undefined ? android.packageNames : [input.packageName],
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
      if (integrity.check) {
        let accepted: boolean;
        try {
          accepted = await integrity.check(verdict, { packageName: appId });
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          throw new AppCheckError('attestation_rejected', `verdict rejected by checkVerdict: ${message}`, { cause: error });
        }
        if (!accepted) throw new AppCheckError('attestation_rejected', 'verdict rejected by checkVerdict');
      }
      await this.consumeChallenge(challenge, now);

      const keyId = base64UrlEncode(await sha256(publicKey));
      const deviceId = `android:${keyId}`;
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
      };
      await store.put(deviceId, JSON.stringify(record), { ttlSeconds: integrity.reattestAfterSeconds });

      const response = await this.issueToken(
        { platform: 'android', appId, deviceId, proofKey: proofKeyOf(publicKey), development: false },
        now,
      );
      return { response: { ...response, keyId }, event: { deviceId, appId } };
    });
  }

  assertAndroid(input: AndroidAssertInput): Promise<ExchangeResponse> {
    return this.exchange('android/assert', 'android', async () => {
      const android = this.requireAndroid();
      const store = this.requireStore();
      const now = this.nowSeconds();
      const challenge = await this.checkChallenge(input.challenge, now);
      const deviceId = `android:${base64UrlEncode(decodeField(input.keyId, 'keyId'))}`;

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
      if (now - record.at >= lifetime) {
        throw new AppCheckError('reattestation_required', 'device key is due for a new attestation');
      }
      const drift = integrity
        ? playIntegrityPolicyDrift(record, android, integrity)
        : keyAttestationPolicyDrift(record, android, hardware!);
      if (drift) throw new AppCheckError('reattestation_required', drift);

      const signature = parseEcdsaSignature(decodeField(input.signature, 'signature'));
      const key = await importEcPublicKey(base64Decode(record.pk), 'P-256');
      if (!(await verifyEcdsa(key, 'SHA-256', signature, utf8(input.challenge)))) {
        throw new AppCheckError('assertion_rejected', 'signature does not match the registered device key');
      }

      // An attestation key revoked since this key was registered (a leaked keybox, say)
      // takes the key with it. The list is cached, so this rarely costs any I/O.
      let warning: string | undefined;
      if (hardware?.revocation && record.rv) {
        let status: RevocationSnapshot | undefined;
        try {
          status = await hardware.revocation.snapshot(store, this.now());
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
      await this.consumeChallenge(challenge, now);

      return {
        response: await this.issueToken(
          {
            platform: 'android',
            appId: record.app,
            deviceId,
            proofKey: proofKeyOf(base64Decode(record.pk)),
            development: false,
          },
          now,
        ),
        event: { deviceId, appId: record.app, warning },
      };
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
    return this.tokens.verify(token?.trim(), this.nowSeconds());
  }

  verifyProof(token: VerifiedAppToken, input: ProofInput): Promise<void> {
    return verifyProof(token, input, { nowSeconds: this.nowSeconds(), maxAgeSeconds: this.proofMaxAgeSeconds });
  }

  async verifyRequest(request: Request, options: VerifyRequestOptions = {}): Promise<VerifiedAppToken> {
    const bodyLimit = maxBodyBytes(options.maxBodyBytes); // a bad option fails every request, not only some
    const token = await this.verifyToken(request.headers.get(options.header ?? 'x-app-check'));
    if (options.requireProof ?? true) {
      const url = new URL(request.url);
      await this.verifyProof(token, {
        proof: request.headers.get(options.proofHeader ?? 'x-app-check-proof'),
        method: request.method,
        path: url.pathname + url.search,
        // Cloned so the handler can still read the body afterwards.
        body:
          options.verifyBody === false
            ? undefined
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
      switch (route.replace(/^\/+|\/+$/g, '')) {
        case 'challenge':
          result = await this.createChallenge();
          break;
        case 'ios/attest':
          result = await this.attestIos({
            keyId: text(fields, 'keyId', 128),
            challenge: text(fields, 'challenge', 128),
            attestation: text(fields, 'attestation', 32_768),
          });
          break;
        case 'ios/assert':
          result = await this.assertIos({
            keyId: text(fields, 'keyId', 128),
            challenge: text(fields, 'challenge', 128),
            assertion: text(fields, 'assertion', 4096),
          });
          break;
        case 'android/play-integrity':
          result = await this.attestAndroidPlayIntegrity({
            challenge: text(fields, 'challenge', 128),
            integrityToken: text(fields, 'integrityToken', 32_768),
            publicKey: text(fields, 'publicKey', 1024),
            signature: text(fields, 'signature', 256),
            packageName: fields.packageName === undefined ? undefined : text(fields, 'packageName', 256),
          });
          break;
        case 'android/key-attestation':
          result = await this.attestAndroidKeyAttestation({
            challenge: text(fields, 'challenge', 128),
            certificateChain: certificateList(fields.certificateChain),
            packageName: fields.packageName === undefined ? undefined : text(fields, 'packageName', 256),
          });
          break;
        case 'android/assert':
          result = await this.assertAndroid({
            keyId: text(fields, 'keyId', 128),
            challenge: text(fields, 'challenge', 128),
            signature: text(fields, 'signature', 256),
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

  private requireStore(): AppCheckStore {
    if (!this.store) throw new AppCheckError('misconfigured', 'device keys require a store');
    return this.store;
  }

  private async checkChallenge(challenge: string, nowSeconds: number): Promise<VerifiedChallenge> {
    if (typeof challenge !== 'string') throw new AppCheckError('invalid_request', 'challenge is required');
    const verified = await this.challenges.verify(challenge, nowSeconds);
    if (this.oneTimeChallenges && (await this.requireStore().get(`challenge:${verified.id}`)) !== null) {
      throw new AppCheckError('invalid_challenge', 'challenge was already used');
    }
    return verified;
  }

  /** Marks a challenge used. Called only once verification passed, so a failed attempt can be retried. */
  private async consumeChallenge(challenge: VerifiedChallenge, nowSeconds: number): Promise<void> {
    if (!this.oneTimeChallenges) return;
    await this.requireStore().put(`challenge:${challenge.id}`, '1', {
      ttlSeconds: challenge.expiresAt - nowSeconds + this.clockSkewSeconds,
    });
  }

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

  private emit(event: AppCheckEvent): void {
    if (!this.onEvent) {
      // Unexpected failures must not disappear just because no listener is attached.
      if (event.code === 'internal_error' || event.code === 'misconfigured') {
        console.error(`[app-check] ${event.route} failed: ${event.reason}`, event.error);
      }
      if (event.warning) console.warn(`[app-check] ${event.route}: ${event.warning}`);
      return;
    }
    try {
      this.onEvent(event);
    } catch {
      // a broken listener must not fail the exchange
    }
  }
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

function text(fields: Record<string, unknown>, name: string, maxLength: number): string {
  const value = fields[name];
  if (typeof value !== 'string' || value === '') throw new AppCheckError('invalid_request', `${name} is required`);
  if (value.length > maxLength) throw new AppCheckError('invalid_request', `${name} is too long`);
  return value;
}

function certificateList(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 8 || value.some((item) => typeof item !== 'string' || item.length > 8192)) {
    throw new AppCheckError('invalid_request', 'certificateChain must be an array of base64 certificates');
  }
  return value as string[];
}

/** The form a device key takes inside a token: base64url of the uncompressed P-256 point. */
function proofKeyOf(spki: Uint8Array): string {
  return base64UrlEncode(ecPointFromSpki(spki));
}

function decodeField(value: unknown, name: string): Uint8Array {
  if (typeof value !== 'string' || value === '') throw new AppCheckError('invalid_request', `${name} is required`);
  try {
    return base64Decode(value);
  } catch {
    throw new AppCheckError('invalid_request', `${name} is not valid base64`);
  }
}

function resolveKeyAttestation(config: KeyAttestationConfig): ResolvedKeyAttestation {
  let roots: Certificate[];
  try {
    roots = (config.rootCertificates ?? GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM).map((anchor) =>
      parseCertificate(typeof anchor === 'string' ? pemToDer(anchor) : anchor),
    );
  } catch (error) {
    throw new AppCheckError('misconfigured', 'android.keyAttestation.rootCertificates could not be parsed', { cause: error });
  }
  const bootStates = config.bootStates ?? ['verified'];
  const selfSignedBootKeys = (config.selfSignedBootKeys ?? []).map((key) =>
    decodeDigest(key, 'android.keyAttestation.selfSignedBootKeys'),
  );
  if (bootStates.includes('self-signed') && selfSignedBootKeys.length === 0) {
    throw new AppCheckError(
      'misconfigured',
      "android.keyAttestation.bootStates includes 'self-signed': list the accepted OS signing keys in selfSignedBootKeys",
    );
  }
  const minPatchLevel = config.minPatchLevel;
  if (minPatchLevel !== undefined && !(Number.isInteger(minPatchLevel) && /^(19|20)\d\d(0[1-9]|1[0-2])$/.test(String(minPatchLevel)))) {
    throw new AppCheckError('misconfigured', 'android.keyAttestation.minPatchLevel must be a YYYYMM number, e.g. 202501');
  }
  return {
    roots,
    bootStates,
    selfSignedBootKeys,
    acceptedBootKeys: new Set(selfSignedBootKeys.map(base64UrlEncode)),
    requireStrongBox: config.requireStrongBox ?? false,
    requireRemoteProvisioning: config.requireRemoteProvisioning ?? false,
    minPatchLevel,
    reattestAfterSeconds: seconds(config.reattestAfterSeconds, 30 * DAY_SECONDS, 'android.keyAttestation.reattestAfterSeconds'),
    revocation: config.revocationList === false ? undefined : new RevocationList(config.revocationList),
    check: config.checkAttestation,
  };
}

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
  return undefined;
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

function parseRecord<T>(value: string | null): T | undefined {
  if (!value) return undefined;
  try {
    const parsed = JSON.parse(value);
    return parsed !== null && typeof parsed === 'object' ? (parsed as T) : undefined;
  } catch {
    return undefined;
  }
}

async function readBody(request: Request, limit: number): Promise<string> {
  return utf8Decode(await readBytes(request, limit, () => new AppCheckError('invalid_request', 'body is too large')));
}

function payloadTooLarge(): AppCheckError {
  return new AppCheckError('payload_too_large', 'request body exceeds maxBodyBytes');
}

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

function toResponse(result: AppCheckHttpResult): Response {
  return new Response(JSON.stringify(result.body), {
    status: result.status,
    headers: { ...result.headers, 'content-type': 'application/json; charset=utf-8' },
  });
}
