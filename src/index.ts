// Public API. `createAppCheck` runs the whole flow: challenges, attestation, tokens and
// request proofs (options in config.ts). The platform verifiers it is built on are exported
// too, for callers that assemble their own flow.

export { createAppCheck } from './app-check';
export type {
  AppCheck,
  AndroidAssertInput,
  AndroidKeyAttestationInput,
  AndroidPlayIntegrityInput,
  CheckInput,
  CheckOptions,
  CheckRequestOptions,
  DebugExchangeInput,
  IosAssertInput,
  IosAttestInput,
  RequestCheckResult,
  VerifyRequestOptions,
} from './app-check';
export type {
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
  TokenKeysConfig,
} from './config';
export { AppCheckError, isAppCheckError } from './errors';
export type { AppCheckErrorCode } from './errors';
export type { Platform, VerifiedAppToken } from './token';
export { canonicalProofHost, createProofMessage, proofAuthorizationDigest, proofBodyDigest } from './proof';
export type { ProofInput, ProofMessageInput } from './proof';

export { MemoryStore } from './store';
export type { AppCheckStore } from './store';

// Android hardware key attestation: chain validation and the policy on the attested key.
export { evaluateKeyDescription, parseKeyDescription, verifyKeyAttestation } from './android/key-attestation';
export type {
  AttestationApplicationId,
  AuthorizationList,
  KeyAttestationInput,
  KeyAttestationPolicy,
  KeyAttestationResult,
  KeyDescription,
  RootOfTrust,
  SecurityLevel,
  VerifiedBootState,
} from './android/key-attestation';
export { GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM } from './android/roots';

// Play Integrity: token decoding and the policy on the verdict.
export {
  GoogleIntegrityDecoder,
  LocalIntegrityDecoder,
  evaluateIntegrityVerdict,
  playIntegrityRequestHash,
} from './android/play-integrity';
export type {
  AppLicensingVerdict,
  AppRecognitionVerdict,
  DeviceRecognitionLabel,
  IntegrityTokenDecoder,
  IntegrityVerdict,
  IntegrityVerdictPolicy,
  PlayIntegrityGoogleApi,
  PlayIntegrityResponseKeys,
  PlayProtectVerdict,
  ServiceAccountKey,
} from './android/play-integrity';

// Lower-level building blocks, for callers that want App Attest verification without the token flow.
export { AttestationError, verifyAttestation } from './ios/attestation';
export type { AttestationInput, AttestationResult } from './ios/attestation';
export { verifyAssertion } from './ios/assertion';
export type { AssertionInput, AssertionResult } from './ios/assertion';
export type { AuthenticatorExtensions } from './ios/authenticator-data';
export { APPLE_APP_ATTEST_ROOT_CA_PEM } from './ios/root-ca';
export { parseCertificate } from './util/x509';
export type { Certificate } from './util/x509';
