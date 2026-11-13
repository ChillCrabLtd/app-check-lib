import type { KeyDescription, VerifiedBootState } from './android/key-attestation';
import type {
  AppRecognitionVerdict,
  DeviceRecognitionLabel,
  IntegrityVerdict,
  PlayIntegrityGoogleApi,
  PlayIntegrityResponseKeys,
  PlayProtectVerdict,
} from './android/play-integrity';
import type { AuthenticatorExtensions } from './apple/authenticator-data';
import type { AppCheckErrorCode } from './errors';
import type { AppCheckStore } from './store';
import type { Platform } from './token';

export interface AppCheckConfig {
  /**
   * Secret(s) that sign tokens and challenges, at least 32 characters each.
   * To rotate, put the new secret first and keep the old one until its tokens expire.
   */
  secret: string | string[];
  /** Where device keys live (`MemoryStore`, or your own over Redis, SQL…). Required as soon as `ios` or `android` is configured. */
  store?: AppCheckStore;
  ios?: IosConfig;
  android?: AndroidConfig;
  /**
   * Debug secrets for builds that cannot attest: simulators, emulators, CI. Whoever
   * presents one at the `debug` route gets a token without any attestation, so set
   * this on development servers only and keep the values out of release builds.
   * At least 32 characters each (a UUID will do). The resulting tokens carry
   * `debug: true`, skip request proofs, and are refused by any server that has no
   * `debugTokens` of its own.
   */
  debugTokens?: string[];
  /**
   * Accept tokens issued for App Attest development-environment keys. Defaults to
   * `ios.allowDevelopment`, so a production server refuses such tokens even when a
   * development server shares its secret. Set it on verify-only services that should.
   */
  acceptDevelopmentTokens?: boolean;
  /** Lifetime of an app check token. Default 3600 (1 hour). */
  tokenTtlSeconds?: number;
  /** How long a challenge stays usable. Default 300 (5 minutes). */
  challengeTtlSeconds?: number;
  /**
   * Record used challenges in the store and refuse to accept one twice.
   * Costs a read and a write per exchange; off by default because challenges are
   * short-lived and iOS assertions already carry a replay counter.
   */
  oneTimeChallenges?: boolean;
  /** `iss` claim of issued tokens. Default "app-check". */
  issuer?: string;
  /**
   * How far a request proof's timestamp may be from the server's clock, either way.
   * Default 300. Clients should derive server time from `expiresAt - expiresIn`.
   */
  proofMaxAgeSeconds?: number;
  /** Tolerated clock difference when checking timestamps. Default 60. */
  clockSkewSeconds?: number;
  /** Include the specific failure reason in error responses. Leave off in production. */
  exposeErrorDetails?: boolean;
  /** Called after every exchange attempt; use it for logs and metrics. */
  onEvent?: (event: AppCheckEvent) => void;
  /** Clock override for tests, in milliseconds. */
  now?: () => number;
}

export interface IosConfig {
  /** The 10-character App ID prefix (usually the Team ID). */
  teamId: string;
  bundleId: string | string[];
  /**
   * Accept keys from the App Attest development environment (debug builds).
   * Default false: production servers should only see production keys.
   */
  allowDevelopment?: boolean;
  /**
   * Forget a device key this long after its last use; the app then attests a new key.
   * Default 90 days.
   */
  keyTtlSeconds?: number;
  /**
   * Make the app attest a new key once its key is this old, even while it is in use.
   * Unset by default: each new key costs the device a call to Apple (`attestKey`), and
   * an App Attest key cannot leave the Secure Enclave anyway. Set it (e.g. 180 days)
   * to re-check the app's integrity and validation category periodically.
   * Keys due for it get `reattestation_required` at their next refresh.
   */
  reattestAfterSeconds?: number;
  /**
   * When set, attestations must carry one of these launch validation categories
   * (4 = App Store, 2 = TestFlight, 3 = development signing, 5 = ad hoc/enterprise).
   * OS versions that predate the field are rejected, so leave unset unless you need it.
   * Also applies to keys registered earlier: a key whose category is no longer listed
   * gets `unknown_key` at its next refresh and must attest again.
   */
  allowedValidationCategories?: number[];
  /** Trust anchor override (PEM or DER) for tests. Defaults to Apple's App Attest root. */
  rootCertificate?: string | Uint8Array;
}

/**
 * Android apps attest in exactly one of two ways, set by which of `playIntegrity` and
 * `keyAttestation` is configured, and refresh their tokens the same way afterwards
 * (`android/assert`, a signature by the registered device key):
 *
 * - Play Integrity (`android/play-integrity`), the standard flow: Google Play vouches
 *   for the app and the device, and the verdict is bound to the device key;
 * - hardware key attestation (`android/key-attestation`), for apps that also run without
 *   Google Play: the Keystore certifies the device key itself, offline and without quota.
 *
 * Only one is accepted at a time, so a device cannot pick whichever is easier to pass.
 * Switching flows sends keys registered through the other one back to attest.
 */
export interface AndroidConfig {
  packageName: string | string[];
  /**
   * SHA-256 digests of the accepted app signing certificates, in hex (with or without
   * colons, as Play Console and `keytool` print them) or base64. Required: together with
   * the package name, this is what tells the genuine app from a repackaged one.
   * Used by both attestation flows.
   */
  certificateSha256Digests: string[];
  /** Attest with Play Integrity (`android/play-integrity`). The standard flow. */
  playIntegrity?: PlayIntegrityConfig;
  /**
   * Attest with hardware key attestation (`android/key-attestation`) instead of Play
   * Integrity; `{}` for the defaults.
   */
  keyAttestation?: KeyAttestationConfig;
}

/** The hardware key attestation flow. */
export interface KeyAttestationConfig {
  /**
   * Accepted verified boot states. Default `['verified']`: locked bootloader running
   * the manufacturer's OS. Adding `'self-signed'` admits locked devices running a
   * user-installed OS, but only those listed in `selfSignedBootKeys`. With
   * `'unverified'` the reported app identity can be forged.
   */
  bootStates?: VerifiedBootState[];
  /**
   * Required with `'self-signed'` in `bootStates`: the `verifiedBootKey` values (SHA-256
   * of the OS signing key, hex or base64) of the self-signed operating systems you accept,
   * e.g. the ones GrapheneOS publishes per device. A self-signed OS reports the app's
   * identity itself, so anyone could otherwise build one that names your app.
   */
  selfSignedBootKeys?: string[];
  /** Only accept keys held in a StrongBox secure element. Default false (TEE is enough). */
  requireStrongBox?: boolean;
  /**
   * Only accept keys certified through Remote Key Provisioning, whose attestation keys
   * Google issues for a short time and can revoke per device. Factory-provisioned
   * attestation keys ("keyboxes") are long-lived and some have leaked: until Google
   * revokes a leaked one, its holder can fake every attested value. Default false,
   * because older devices only have factory keys: measure the share of each through
   * `checkAttestation`'s `provisioning` before turning it on. Also applies to keys
   * registered earlier, at their next refresh.
   */
  requireRemoteProvisioning?: boolean;
  /**
   * Oldest accepted security patch level of the device, as YYYYMM (e.g. 202501),
   * attested by the secure hardware. Devices without a recent patch may carry known
   * TEE vulnerabilities. Unset by default. Also applies to keys registered earlier,
   * at their next refresh.
   */
  minPatchLevel?: number;
  /**
   * How long an attested key may keep refreshing tokens before the app must attest
   * a new one, which re-checks the device's boot state. Default 30 days.
   *
   * A tightened policy does not wait for this: a key whose signing certificate digest,
   * boot state or (with `requireStrongBox`) security level is no longer accepted gets
   * `reattestation_required` at its next refresh.
   */
  reattestAfterSeconds?: number;
  /**
   * Google's attestation certificate status list, fetched about once a day.
   * Pass `false` to skip revocation checks (not recommended: leaked attestation
   * keys are only caught through this list).
   */
  revocationList?: false | { fetch?: typeof fetch; url?: string };
  /**
   * Extra policy on the attested key. Return false, or throw, to reject: either way the
   * client gets `attestation_rejected` and `onEvent` the reason. Runs only when a key is
   * attested, not on each refresh.
   */
  checkAttestation?: (description: KeyDescription, context: AndroidAttestationContext) => boolean | Promise<boolean>;
  /** Trust anchor override (PEM or DER) for tests. Defaults to Google's hardware attestation roots. */
  rootCertificates?: Array<string | Uint8Array>;
}

/**
 * The Play Integrity flow. Set exactly one way to decode tokens: `responseKeys`
 * (locally, classic requests only, no call to Google) or `googleApi` (Google's
 * `decodeIntegrityToken`, classic and standard requests, counts against the quota).
 */
export interface PlayIntegrityConfig {
  /** Play Console → App integrity → Play Integrity API → Response encryption: "Manage and download my response encryption keys". */
  responseKeys?: PlayIntegrityResponseKeys;
  /** Decode through Google's server, with the service account of the Cloud project linked in Play Console. */
  googleApi?: PlayIntegrityGoogleApi;
  /**
   * Accepted `appRecognitionVerdict` values. Default `['PLAY_RECOGNIZED']`: the exact
   * binary Play distributed. Add `'UNRECOGNIZED_VERSION'` for builds Play has not seen
   * (sideloaded test builds); the package name and signing certificate are still checked.
   */
  appRecognition?: Array<Exclude<AppRecognitionVerdict, 'UNEVALUATED'>>;
  /**
   * Device recognition labels, any one of which is enough. Default
   * `['MEETS_DEVICE_INTEGRITY']`: a genuine, Play-certified Android device. Use
   * `['MEETS_STRONG_INTEGRITY']` to also require hardware-backed boot integrity and a
   * recent security patch; `'MEETS_BASIC_INTEGRITY'` admits rooted devices and
   * unlocked bootloaders; `'MEETS_VIRTUAL_INTEGRITY'` admits Google Play Games for PC.
   */
  deviceIntegrity?: DeviceRecognitionLabel[];
  /** Require `appLicensingVerdict: LICENSED` (the user installed or bought the app on Play). Default false. */
  requireLicensed?: boolean;
  /**
   * When set, the Play Protect verdict must be one of these, e.g. `['NO_ISSUES', 'NO_DATA']`.
   * Needs the "Play Protect verdict" response turned on in Play Console. Unset by default.
   */
  playProtect?: PlayProtectVerdict[];
  /** Accept test responses configured in Play Console (`testingDetails.isTestingResponse`). Default false. */
  allowTestResponses?: boolean;
  /**
   * How long a key registered through Play Integrity may keep refreshing tokens before
   * the app must request a new verdict. Default 7 days. Each attestation costs one
   * Play Integrity request from the app's daily quota (10,000 by default).
   */
  reattestAfterSeconds?: number;
  /**
   * Extra policy on the verdict, e.g. on `recentDeviceActivity` or `appAccessRiskVerdict`.
   * Return false, or throw, to reject with `attestation_rejected`. Runs only at attestation.
   */
  checkVerdict?: (verdict: IntegrityVerdict, context: { packageName: string }) => boolean | Promise<boolean>;
}

/** What `checkAttestation` learns about an attestation besides its key description. */
export interface AndroidAttestationContext {
  /** The configured package the attestation was accepted for. */
  packageName: string;
  /** How the device got its attestation key: burnt in at the factory, or Remote Key Provisioning. */
  provisioning: 'factory' | 'remote';
  /** Serial numbers of the chain's certificates below the root, lowercase hex. */
  chainSerials: string[];
}

export type AppCheckRoute =
  | 'challenge'
  | 'ios/attest'
  | 'ios/assert'
  | 'android/play-integrity'
  | 'android/key-attestation'
  | 'android/assert'
  | 'debug';

export interface AppCheckEvent {
  route: AppCheckRoute;
  platform?: Platform;
  ok: boolean;
  /** Set when `ok` is false. */
  code?: AppCheckErrorCode;
  /** The specific failure reason. */
  reason?: string;
  error?: unknown;
  deviceId?: string;
  appId?: string;
  /** iOS attestation extras, when the OS provides them. */
  extensions?: AuthenticatorExtensions;
  /**
   * Something an operator should look at although the exchange went through, such as
   * an Android attestation status list that could not be refreshed for a while.
   */
  warning?: string;
}

export interface ChallengeResponse {
  challenge: string;
  /** Seconds until the challenge expires. */
  expiresIn: number;
}

export interface ExchangeResponse {
  token: string;
  /** Seconds until the token expires. */
  expiresIn: number;
  /** Unix seconds. */
  expiresAt: number;
  /** Android attestations only: the identifier of the device key, to send with later `android/assert` calls. */
  keyId?: string;
}

export interface AppCheckHttpResult {
  status: number;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}
