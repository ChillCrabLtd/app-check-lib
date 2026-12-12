// App Attest attestation: the one-time proof, made with Apple's help, that a new key lives
// in the Secure Enclave of a genuine device running the app.

import { concatBytes, equalBytes, utf8 } from '../util/bytes';
import { decodeCbor } from '../util/cbor';
import { sha256 } from '../util/crypto';
import { TAG, derChildren, parseDer } from '../util/der';
import { parseCertificate, verifyCertificateChain, type Certificate } from '../util/x509';
import { parseAuthenticatorData, type AuthenticatorExtensions } from './authenticator-data';

/**
 * The credential certificate's nonce extension. 1.2.840.113635 is Apple's OID arc
 * (iso.member-body.us.apple); Apple assigns everything below it.
 */
const OID_APPLE_NONCE = '1.2.840.113635.100.8.2';
// The AAGUID (16 bytes of authenticator data) tells the App Attest environment apart.
// Apple's validation steps name the first value, its testing guide the second; both mean the sandbox.
const AAGUIDS_DEVELOPMENT = [utf8('appattestdevelop'), utf8('appattestsandbox')];
/** Production: "appattest" followed by seven zero bytes. */
const AAGUID_PRODUCTION = concatBytes(utf8('appattest'), new Uint8Array(7));

export interface AttestationInput {
  /** The CBOR attestation object from `DCAppAttestService.attestKey`. */
  attestation: Uint8Array;
  /** The key identifier from `generateKey`, decoded. */
  keyId: Uint8Array;
  /** SHA-256 of the challenge the app passed to `attestKey`. */
  clientDataHash: Uint8Array;
  /** Accepted App IDs (`<teamId>.<bundleId>`). */
  appIds: string[];
  /** Accept keys from the development (sandbox) environment. */
  allowDevelopment: boolean;
  /** Trust anchor: Apple's App Attest root CA. */
  root: Certificate;
  /** Current time, Unix milliseconds. */
  nowMs: number;
  /** Tolerated clock difference when checking validity periods, in milliseconds. */
  clockSkewMs: number;
}

export interface AttestationResult {
  /** The attested P-256 key as SubjectPublicKeyInfo DER. Store it to verify assertions. */
  publicKey: Uint8Array;
  /** Which of the accepted App IDs the attestation is for. */
  appId: string;
  /** The App Attest environment, from the AAGUID. */
  environment: 'production' | 'development';
  /** Receipt for Apple's fraud-risk API; not used by this library. */
  receipt?: Uint8Array;
  extensions: AuthenticatorExtensions;
}

/** Thrown with the specific step that failed; callers map it to their own error type. */
export class AttestationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestationError';
  }
}

/**
 * Verifies an App Attest attestation object entirely offline, following
 * "Validating apps that connect to your server" step by step.
 */
export async function verifyAttestation(input: AttestationInput): Promise<AttestationResult> {
  let authData: Uint8Array;
  let certificates: Certificate[];
  let receipt: Uint8Array | undefined;
  try {
    const object = decodeCbor(input.attestation);
    if (!(object instanceof Map) || object.get('fmt') !== 'apple-appattest') throw new Error('unexpected format');
    const statement = object.get('attStmt');
    const data = object.get('authData');
    if (!(statement instanceof Map) || !(data instanceof Uint8Array)) throw new Error('missing fields');
    const x5c = statement.get('x5c');
    // Apple sends exactly the credential certificate and its intermediate. Anything else is
    // not an App Attest attestation, and longer chains only cost signature checks to reject.
    if (!Array.isArray(x5c) || x5c.length !== 2) throw new Error('x5c must hold the credential and intermediate certificates');
    certificates = x5c.map((der) => {
      if (!(der instanceof Uint8Array)) throw new Error('bad x5c entry');
      return parseCertificate(der);
    });
    const receiptValue = statement.get('receipt');
    if (receiptValue instanceof Uint8Array) receipt = receiptValue;
    authData = data;
  } catch (error) {
    throw new AttestationError(`attestation object is malformed: ${(error as Error).message}`);
  }

  // Apple signs with ECDSA only (1.2.840.10045.4.3.x are the ecdsa-with-SHA-2 signature algorithms).
  if (certificates.some((certificate) => certificate.keyAlgorithm !== 'EC' || !certificate.signatureAlgorithm.startsWith('1.2.840.10045.4.3.'))) {
    throw new AttestationError('certificate chain rejected: App Attest certificates use ECDSA');
  }
  const credentialCertificate = certificates[0];
  // The credential certificate certifies the device key, never another certificate.
  if (credentialCertificate.isCa) throw new AttestationError('certificate chain rejected: credential certificate is a CA');

  // Steps 2-5 come before step 1: they cost hashes, where the chain costs signature checks,
  // so an attestation replayed against a new challenge is turned away cheaply. Every step
  // must pass, so the order changes nothing else.

  // 2-4. The credential certificate commits to SHA-256(authData || clientDataHash).
  const nonce = await sha256(concatBytes(authData, input.clientDataHash));
  if (!equalBytes(readNonceExtension(credentialCertificate), nonce)) {
    throw new AttestationError('nonce does not match: wrong challenge or tampered attestation');
  }

  // 5. The key identifier is the hash of the attested public key.
  const publicKey = credentialCertificate.publicKey;
  if (credentialCertificate.curve?.name !== 'P-256' || publicKey.length !== 65 || publicKey[0] !== 0x04) {
    throw new AttestationError('attested key is not an uncompressed P-256 key');
  }
  if (!equalBytes(await sha256(publicKey), input.keyId)) {
    throw new AttestationError('key identifier does not match the attested key');
  }

  // 1. The certificate chain leads to Apple's App Attest root.
  try {
    await verifyCertificateChain(certificates, input.root, input.nowMs, input.clockSkewMs);
  } catch (error) {
    throw new AttestationError(`certificate chain rejected: ${(error as Error).message}`);
  }

  let parsed;
  try {
    parsed = parseAuthenticatorData(authData, 'attestation');
  } catch (error) {
    throw new AttestationError((error as Error).message);
  }

  // 6. The attestation was made by one of our apps.
  let appId: string | undefined;
  for (const candidate of input.appIds) {
    if (equalBytes(await sha256(utf8(candidate)), parsed.rpIdHash)) appId = candidate;
  }
  if (!appId) throw new AttestationError('attestation is for a different app');

  // 7. A freshly attested key has never signed an assertion.
  if (parsed.counter !== 0) throw new AttestationError('counter is not zero');

  // 8. Environment.
  let environment: 'production' | 'development';
  if (equalBytes(parsed.aaguid!, AAGUID_PRODUCTION)) environment = 'production';
  else if (AAGUIDS_DEVELOPMENT.some((aaguid) => equalBytes(parsed.aaguid!, aaguid))) environment = 'development';
  else throw new AttestationError('unknown aaguid');
  if (environment === 'development' && !input.allowDevelopment) {
    throw new AttestationError('development-environment keys are not accepted');
  }

  // 9. The credential ID is the key identifier.
  if (!equalBytes(parsed.credentialId!, input.keyId)) {
    throw new AttestationError('credential ID does not match the key identifier');
  }

  return { publicKey: credentialCertificate.spki, appId, environment, receipt, extensions: parsed.extensions };
}

/** Extension 1.2.840.113635.100.8.2 is `SEQUENCE { [1] EXPLICIT OCTET STRING nonce }`. */
function readNonceExtension(certificate: Certificate): Uint8Array {
  const extension = certificate.extensions.get(OID_APPLE_NONCE);
  if (!extension) throw new AttestationError('credential certificate has no nonce extension');
  try {
    const sequence = parseDer(extension.value);
    if (sequence.tag !== TAG.SEQUENCE) throw new Error('not a sequence');
    const tagged = derChildren(sequence.value).find((child) => child.tag === 0xa1);
    if (!tagged) throw new Error('no [1] element');
    const octets = parseDer(tagged.value);
    if (octets.tag !== TAG.OCTET_STRING) throw new Error('not an octet string');
    return octets.value;
  } catch (error) {
    throw new AttestationError(`nonce extension is malformed: ${(error as Error).message}`);
  }
}
