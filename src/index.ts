export { createAppCheck } from './app-check';
export type {
  AppCheck,
  AndroidAssertInput,
  AndroidKeyAttestationInput,
  AndroidPlayIntegrityInput,
  DebugExchangeInput,
  IosAssertInput,
  IosAttestInput,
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
  IosConfig,
  KeyAttestationConfig,
  PlayIntegrityConfig,
} from './config';
export { AppCheckError, isAppCheckError } from './errors';
export type { AppCheckErrorCode } from './errors';
export type { Platform, VerifiedAppToken } from './token';
export { createProofMessage, proofBodyDigest } from './proof';
export type { ProofInput } from './proof';

export { MemoryStore } from './store';
export type { AppCheckStore } from './store';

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
export { AttestationError, verifyAttestation } from './apple/attestation';
export type { AttestationInput, AttestationResult } from './apple/attestation';
export { verifyAssertion } from './apple/assertion';
export type { AssertionInput, AssertionResult } from './apple/assertion';
export type { AuthenticatorExtensions } from './apple/authenticator-data';
export { APPLE_APP_ATTEST_ROOT_CA_PEM } from './apple/root-ca';
export { parseCertificate } from './util/x509';
export type { Certificate } from './util/x509';
