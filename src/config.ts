// Every configuration option of `createAppCheck`, with its default, and the shapes of what
// the exchange routes answer and `onEvent` receives.

import type { KeyDescription, VerifiedBootState } from './android/key-attestation';
import type {
  AppRecognitionVerdict,
  DeviceRecognitionLabel,
  IntegrityVerdict,
  PlayIntegrityGoogleApi,
  PlayIntegrityResponseKeys,
  PlayProtectVerdict,
} from './android/play-integrity';
import type { AuthenticatorExtensions } from './ios/authenticator-data';
import type { AppCheckErrorCode } from './errors';
import type { AppCheckStore } from './store';
import type { Platform } from './token';

/** The options of `createAppCheck`. Configure `ios`, `android` or both; with neither, the service verifies tokens issued elsewhere. */
export interface AppCheckConfig {
  /**
   * Secret(s) that sign challenges, and tokens (HS256) unless `tokenKeys` is set; at least
   * 32 characters each. To rotate, put the new secret first and keep the old one until
   * its tokens and challenges expire. Required, except on a service that only verifies
   * tokens with `tokenKeys`.
   */
  secret?: string | string[];
  /**
   * Sign tokens with ES256 (ECDSA P-256) instead of HS256. With HS256 every service that
   * verifies tokens holds the secret, and so could also make them; with `tokenKeys` only
   * the service that issues tokens holds the private key. Tokens of one algorithm are
   * never accepted by a server set up for the other.
   */
  tokenKeys?: TokenKeysConfig;
  /**
   * Where device keys live (`MemoryStore`, or your own over Redis, SQL…). Required as soon
   * as `ios` or `android` is configured, and then it must implement `add` (unless
   * `oneTimeChallenges` is false).
   */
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
   * Record used challenges in the store and refuse to accept one twice, even from
   * concurrent requests (with the store's atomic `add`). Default true when a `store` is
   * set. Costs a read and a write per exchange. Turning it off lets a captured exchange be
   * replayed until its challenge expires, and an App Attest assertion's counter is then
   * the only check against that.
   */
  oneTimeChallenges?: boolean;
  /** `iss` claim of issued tokens: 1 to 256 printable ASCII characters, without `"` or `\`. Default "app-check". */
  issuer?: string;
  /**
   * How far a request proof's timestamp may be from the server's clock, either way.
   * Default 60. Clients should derive server time from `expiresAt - expiresIn`.
   */
  proofMaxAgeSeconds?: number;
  /**
   * Refuse a request proof whose nonce the same device already used, so a captured
   * request cannot be sent again even within `proofMaxAgeSeconds`. Default false.
   * Needs a `store` that implements `add` (one write per request, kept until the proof
   * has expired), shared between instances. An HTTP client that resends a request on
   * its own, after a dropped connection or for a redirect, must sign it again.
   */
  oneTimeProofs?: boolean;
  /**
   * Public host names of this API, e.g. `['api.example.com']`, with the port unless it
   * is 80 or 443. Every proof signs the host the client sent it to. With this list, a
   * proof must be signed for one of these hosts, and the request's `Host` header is not
   * needed. Without it, the proof must match the request's host, which works only if
   * `Host` reaches this service unchanged and requests for other hosts never do
   * (whoever replays a proof also picks `Host`). Set it behind a proxy that rewrites
   * `Host`, and when several services accept the same tokens.
   */
  proofHosts?: string[];
  /** Tolerated clock difference when checking timestamps. Default 60. */
  clockSkewSeconds?: number;
  /** Include the specific failure reason in error responses. Leave off in production. */
  exposeErrorDetails?: boolean;
  /**
   * Refuse API requests that fail `check` or `checkRequest`. Default true. `false` is a
   * log-only mode for rolling out: every outcome is still reported through `onEvent`
   * (or, without a listener, each failure is logged with `console.warn`), but a failing
   * request goes on, unverified and without a caller. Exchanges are never relaxed:
   * whatever this says, a device that fails attestation gets no token. Each call can
   * override it, e.g. to enforce on the routes that grant something while the rest is
   * log-only. `verifyToken`, `verifyProof` and `verifyRequest` always enforce.
   */
  enforce?: boolean;
  /** Called after every exchange attempt and every `check` or `checkRequest`; use it for logs and metrics. */
  onEvent?: (event: AppCheckEvent) => void;
  /** Clock override for tests, in milliseconds. */
  now?: () => number;
}

/** ES256 token keys; see `AppCheckConfig.tokenKeys`. */
export interface TokenKeysConfig {
  /**
   * P-256 private key in unencrypted PKCS #8 PEM ("BEGIN PRIVATE KEY"), on the service
   * that issues tokens: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256
   * -pkeyopt ec_param_enc:named_curve`. Its public half is accepted automatically.
   * `\n` escapes, as some environments store multi-line values, are read as line breaks.
   */
  privateKey?: string;
  /**
   * P-256 public keys in SPKI PEM ("BEGIN PUBLIC KEY") whose tokens are accepted:
   * `openssl pkey -pubout`. On services that only verify, the issuer's public key; on
   * the issuer, the previous key while rotating, until its tokens expire. A token names
   * its key (`kid`, the RFC 7638 thumbprint), so keys are only ever picked from this list.
   */
  publicKeys?: string[];
}

/** iOS: App Attest (`ios/attest`, then `ios/assert` to refresh). */
export interface IosConfig {
  /** The 10-character App ID prefix (usually the Team ID). */
  teamId: string;
  /**
   * The app's bundle ID, or several; each makes an accepted App ID `<teamId>.<bundleId>`.
   * Debug tokens name the first. Up to 255 letters, digits, `.`, `_` or `-`, as is `packageName`.
   */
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
   * gets `reattestation_required` at its next refresh.
   */
  allowedValidationCategories?: number[];
  /**
   * Extra policy on a new key, e.g. Apple's fraud metric: send `receipt` to Apple's
   * App Attest data endpoint (with a DeviceCheck key) and refuse devices that attested
   * too many keys. Return false, or throw, to reject with `attestation_rejected`.
   * Runs only when a key is attested.
   */
  checkAttestation?: (attestation: IosAttestationContext) => boolean | Promise<boolean>;
  /** Trust anchor override (PEM or DER) for tests. Defaults to Apple's App Attest root. */
  rootCertificate?: string | Uint8Array;
}

/** What `ios.checkAttestation` learns about a new App Attest key. */
export interface IosAttestationContext {
  /** `<teamId>.<bundleId>` */
  appId: string;
  /** The key identifier, base64 as the app sent it. */
  keyId: string;
  /** The attested key, SubjectPublicKeyInfo DER. */
  publicKey: Uint8Array;
  environment: 'production' | 'development';
  /**
   * Apple's receipt for the key (PKCS #7), which Apple's server exchanges for the fraud
   * metric. Not covered by the attestation's signature: before relying on it, check that
   * Apple signed it and that it names this `publicKey`, or a device could present
   * another device's receipt.
   */
  receipt?: Uint8Array;
  extensions: AuthenticatorExtensions;
}

/**
 * Android apps attest in exactly one of two ways, set by which of `playIntegrity` and
 * `keyAttestation` is configured, and refresh their tokens the same way afterwards
 * (`android/assert`, a signature by the registered device key). Both prove that the app
 * holds the device key by signing the challenge with it.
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
  /** The app's package name, or several. Debug tokens name the first. */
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
   * `'unverified'` the reported app identity can be forged. `'failed'` is refused.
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
   * keys are only caught through this list). A `url` override must be https.
   *
   * When the list cannot be refreshed, the last copy stays in use, and `onEvent` gets a
   * `warning` once it is 3 days old: alert on it. Once it is 14 days old, new attestations
   * fail with `provider_unavailable` until the list downloads again, while registered keys
   * keep refreshing against that last copy.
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
  /**
   * Decode through Google's server, with the service account of the Cloud project linked in Play Console.
   * Each decode counts against a daily quota, and callers reach it before anything proves they are the
   * app: see `maxDecodesPerMinute` in `PlayIntegrityGoogleApi` for what protects the quota.
   */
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
   * Also require the device key to be certified by the device's secure hardware: the app
   * generates it with the challenge as attestation challenge and sends its certificate
   * chain (`certificateChain`). Play Integrity alone vouches for the device and the app,
   * not for where the key lives. The chain must also report a locked, verified device
   * and one of the configured apps and signing certificates, which a verdict relayed
   * from another device cannot change. Unset by default; `{}` turns it on. Keys
   * registered without a chain must attest again at their next refresh.
   *
   * Recommended. Without it, the server cannot tell a hardware key from a software one:
   * whoever passes the verdict once (on a compromised device, say) can use a key that
   * can be copied, and refresh tokens with it from anywhere until `reattestAfterSeconds`.
   */
  hardwareKey?: PlayIntegrityHardwareKeyConfig;
  /**
   * How long a key registered through Play Integrity may keep refreshing tokens before
   * the app must request a new verdict. Default 30 days. Each attestation costs one
   * Play Integrity request from the app's daily quota (10,000 by default).
   * Without `hardwareKey`, this is also how long a copied key stays usable: consider a
   * few days instead, if the quota allows.
   */
  reattestAfterSeconds?: number;
  /**
   * Extra policy on the verdict, e.g. on `recentDeviceActivity` or `appAccessRiskVerdict`.
   * Return false, or throw, to reject with `attestation_rejected`. Runs only at attestation.
   */
  checkVerdict?: (verdict: IntegrityVerdict, context: { packageName: string }) => boolean | Promise<boolean>;
}

/** Hardware certification of the device key in the Play Integrity flow. */
export interface PlayIntegrityHardwareKeyConfig {
  /** Accepted verified boot states. Default `['verified']`. See `KeyAttestationConfig`. */
  bootStates?: VerifiedBootState[];
  /** Required with `'self-signed'` in `bootStates`. See `KeyAttestationConfig`. */
  selfSignedBootKeys?: string[];
  /** Only accept keys held in a StrongBox secure element. Default false. */
  requireStrongBox?: boolean;
  /** Only accept attestation keys from Remote Key Provisioning; see `KeyAttestationConfig`. Default false. */
  requireRemoteProvisioning?: boolean;
  /** Google's attestation certificate status list; `false` to skip. See `KeyAttestationConfig`, also for when it cannot be refreshed. */
  revocationList?: false | { fetch?: typeof fetch; url?: string };
  /** Trust anchor override (PEM or DER) for tests. Defaults to Google's hardware attestation roots. */
  rootCertificates?: Array<string | Uint8Array>;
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

/** The exchange routes, relative to where the HTTP layer mounts them (e.g. `POST /app-check/<route>`). */
export type AppCheckRoute =
  | 'challenge'
  | 'ios/attest'
  | 'ios/assert'
  | 'android/play-integrity'
  | 'android/key-attestation'
  | 'android/assert'
  | 'debug';

/** The outcome of one exchange, or of one API request check, as `onEvent` receives it. */
export interface AppCheckEvent {
  /** The exchange route, or `'request'` for an API request checked by `check` or `checkRequest`. */
  route: AppCheckRoute | 'request';
  platform?: Platform;
  /** Whether the exchange succeeded and issued a token, or the request passed its checks. */
  ok: boolean;
  /**
   * Request checks only: whether the outcome was enforced. False in log-only mode (`enforce`),
   * where a request that failed (`ok` false) went on, unverified.
   */
  enforced?: boolean;
  /** Request checks only: the method, upper case. */
  method?: string;
  /** Request checks only: the path, without the query string. */
  path?: string;
  /** Set when `ok` is false. */
  code?: AppCheckErrorCode;
  /** The specific failure reason. */
  reason?: string;
  /** What was thrown, for logs. */
  error?: unknown;
  /**
   * As in `VerifiedAppToken`, when the exchange got that far, or when the request's token
   * was valid (also when its proof then failed: for logs, not as a caller to trust).
   */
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

/** The answer of the `challenge` route. */
export interface ChallengeResponse {
  /** Opaque: the app uses it exactly as received. */
  challenge: string;
  /** Seconds until the challenge expires. */
  expiresIn: number;
}

/** The answer of every route that issues a token. */
export interface ExchangeResponse {
  /** The app check token, for the `X-App-Check` header of API requests. */
  token: string;
  /** Seconds until the token expires. */
  expiresIn: number;
  /** Unix seconds. */
  expiresAt: number;
  /** Android attestations only: the identifier of the device key, to send with later `android/assert` calls. */
  keyId?: string;
}

/** An HTTP answer for any framework to send: status, headers and a JSON body. */
export interface AppCheckHttpResult {
  status: number;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}
