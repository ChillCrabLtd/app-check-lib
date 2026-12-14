// X.509 certificate parsing and chain validation (RFC 5280), limited to what App Attest
// and Android key attestation certificates use.

import { equalBytes } from './bytes';
import { importEcPublicKey, src, verifyEcdsa, type EcCurve, type HashName } from './crypto';
import {
  TAG,
  decodeBoolean,
  decodeOid,
  decodeSmallInteger,
  decodeTime,
  derChildren,
  ecdsaDerToRaw,
  expectTag,
  parseDer,
} from './der';

// Algorithms and extensions are named by OIDs; `decodeOid` explains the numbering.

/** id-ecPublicKey (ANSI X9.62, RFC 5480): an elliptic-curve public key; its curve is named separately. */
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
/** rsaEncryption (PKCS #1, RFC 8017): an RSA public key. */
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
/** basicConstraints (RFC 5280): whether the certificate is a CA, and how many CAs may follow below it. */
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
/** keyUsage (RFC 5280): what the certified key may be used for, e.g. signing certificates. */
const OID_KEY_USAGE = '2.5.29.15';
/** The extensions `verifyCertificateChain` acts on; any other one marked critical fails the chain (RFC 5280, 4.2). */
const UNDERSTOOD_CRITICAL_EXTENSIONS = new Set([OID_BASIC_CONSTRAINTS, OID_KEY_USAGE]);

/** Decodes distinguished name values. Not fatal: a name this library cannot read is one it does not match. */
const nameDecoder = new TextDecoder('utf-8', { ignoreBOM: true });

/** Supported named curves by OID; `size` is the length of a coordinate (and of r and s) in bytes. */
const CURVES: Record<string, { name: EcCurve; size: number }> = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 }, // prime256v1 (ANSI X9.62), also secp256r1
  '1.3.132.0.34': { name: 'P-384', size: 48 }, // secp384r1 (SEC 2)
};

/** Supported signature algorithms by OID: the key type that signs, and the hash it signs over. */
const SIGNATURE_ALGORITHMS: Record<string, { key: 'EC' | 'RSA'; hash: HashName }> = {
  '1.2.840.10045.4.3.2': { key: 'EC', hash: 'SHA-256' }, // ecdsa-with-SHA256 (ANSI X9.62)
  '1.2.840.10045.4.3.3': { key: 'EC', hash: 'SHA-384' }, // ecdsa-with-SHA384
  '1.2.840.10045.4.3.4': { key: 'EC', hash: 'SHA-512' }, // ecdsa-with-SHA512
  '1.2.840.113549.1.1.11': { key: 'RSA', hash: 'SHA-256' }, // sha256WithRSAEncryption (PKCS #1)
  '1.2.840.113549.1.1.12': { key: 'RSA', hash: 'SHA-384' }, // sha384WithRSAEncryption
  '1.2.840.113549.1.1.13': { key: 'RSA', hash: 'SHA-512' }, // sha512WithRSAEncryption
};

/** The fields of an X.509 certificate this library uses. */
export interface Certificate {
  /** The whole certificate, DER. */
  raw: Uint8Array;
  /** The signed TBSCertificate TLV. */
  tbs: Uint8Array;
  /** Serial number magnitude, without leading zero octets. */
  serialNumber: Uint8Array;
  /** OID of the issuer's signature algorithm, e.g. `1.2.840.10045.4.3.2` (ECDSA with SHA-256). */
  signatureAlgorithm: string;
  /** Signature bits: a DER-encoded ECDSA signature, or the raw RSA signature. */
  signature: Uint8Array;
  /** The issuer's distinguished name, DER; compare it as bytes, or read it with `parseName`. */
  issuer: Uint8Array;
  /** The subject's distinguished name, DER. */
  subject: Uint8Array;
  /** Start of the validity period, Unix milliseconds. */
  notBefore: number;
  /** End of the validity period, Unix milliseconds. */
  notAfter: number;
  /** SubjectPublicKeyInfo TLV, importable as `spki`. */
  spki: Uint8Array;
  keyAlgorithm: 'EC' | 'RSA';
  /** Set for EC keys. */
  curve?: { name: EcCurve; size: number };
  /** The subjectPublicKey bits: for EC keys, the point in X9.62 uncompressed form. */
  publicKey: Uint8Array;
  /** Extensions by OID, each with its criticality and the DER inside its extnValue. */
  extensions: Map<string, { critical: boolean; value: Uint8Array }>;
  /** The cA flag of basicConstraints. */
  isCa: boolean;
  /** The pathLenConstraint of basicConstraints: how many intermediates may follow below this CA. */
  pathLength?: number;
}

/**
 * Parses the parts of an X.509 certificate needed to validate a chain.
 * Supports EC keys on P-256/P-384 and RSA keys, which covers App Attest and
 * Android key attestation.
 */
export function parseCertificate(der: Uint8Array): Certificate {
  const certificate = expectTag(parseDer(der), TAG.SEQUENCE, 'Certificate');
  const [tbs, outerAlgorithm, signatureBits, ...extra] = derChildren(certificate.value);
  expectTag(tbs, TAG.SEQUENCE, 'TBSCertificate');
  expectTag(outerAlgorithm, TAG.SEQUENCE, 'signatureAlgorithm');
  expectTag(signatureBits, TAG.BIT_STRING, 'signatureValue');
  if (extra.length > 0) throw new Error('X.509: unexpected trailing fields');

  const fields = derChildren(tbs.value);
  let index = 0;
  if (fields[index]?.tag === 0xa0) index++; // [0] version
  let serialNumber = expectTag(fields[index++], TAG.INTEGER, 'serialNumber').value;
  while (serialNumber.length > 1 && serialNumber[0] === 0) serialNumber = serialNumber.subarray(1);
  const innerAlgorithm = expectTag(fields[index++], TAG.SEQUENCE, 'signature');
  const issuer = expectTag(fields[index++], TAG.SEQUENCE, 'issuer');
  const validity = expectTag(fields[index++], TAG.SEQUENCE, 'validity');
  const subject = expectTag(fields[index++], TAG.SEQUENCE, 'subject');
  const spki = expectTag(fields[index++], TAG.SEQUENCE, 'subjectPublicKeyInfo');

  const signatureAlgorithm = algorithmOid(outerAlgorithm.value);
  if (signatureAlgorithm !== algorithmOid(innerAlgorithm.value)) {
    throw new Error('X.509: signature algorithm mismatch');
  }

  const [notBefore, notAfter] = derChildren(validity.value);
  if (!notBefore || !notAfter) throw new Error('X.509: bad validity');

  const [keyAlgorithmId, keyBits] = derChildren(spki.value);
  expectTag(keyAlgorithmId, TAG.SEQUENCE, 'key algorithm');
  expectTag(keyBits, TAG.BIT_STRING, 'subjectPublicKey');
  const [keyType, keyParameters] = derChildren(keyAlgorithmId.value);
  const keyTypeOid = decodeOid(expectTag(keyType, TAG.OID, 'key algorithm OID').value);
  let keyAlgorithm: 'EC' | 'RSA';
  let curve: { name: EcCurve; size: number } | undefined;
  if (keyTypeOid === OID_EC_PUBLIC_KEY) {
    keyAlgorithm = 'EC';
    curve = CURVES[decodeOid(expectTag(keyParameters, TAG.OID, 'named curve').value)];
    if (!curve) throw new Error('X.509: unsupported curve');
  } else if (keyTypeOid === OID_RSA_ENCRYPTION) {
    keyAlgorithm = 'RSA';
  } else {
    throw new Error('X.509: unsupported public key algorithm');
  }

  const extensions = new Map<string, { critical: boolean; value: Uint8Array }>();
  let extensionBlocks = 0;
  for (; index < fields.length; index++) {
    if (fields[index].tag !== 0xa3) continue; // [3] extensions
    if (++extensionBlocks > 1) throw new Error('X.509: duplicate extensions field');
    const list = expectTag(parseDer(fields[index].value), TAG.SEQUENCE, 'Extensions');
    for (const extension of derChildren(list.value)) {
      const parts = derChildren(expectTag(extension, TAG.SEQUENCE, 'Extension').value);
      if (parts.length !== 2 && parts.length !== 3) throw new Error('X.509: bad extension');
      const oid = decodeOid(expectTag(parts[0], TAG.OID, 'extnID').value);
      const critical = parts.length === 3 && decodeBoolean(expectTag(parts[1], TAG.BOOLEAN, 'critical'));
      const value = expectTag(parts[parts.length - 1], TAG.OCTET_STRING, 'extnValue').value;
      // RFC 5280 forbids repeats; honouring either copy would let two readers disagree.
      if (extensions.has(oid)) throw new Error('X.509: duplicate extension');
      extensions.set(oid, { critical, value });
    }
  }

  let isCa = false;
  let pathLength: number | undefined;
  const basicConstraints = extensions.get(OID_BASIC_CONSTRAINTS);
  if (basicConstraints) {
    const parts = derChildren(expectTag(parseDer(basicConstraints.value), TAG.SEQUENCE, 'BasicConstraints').value);
    for (const part of parts) {
      if (part.tag === TAG.BOOLEAN) isCa = decodeBoolean(part);
      else if (part.tag === TAG.INTEGER) pathLength = decodeSmallInteger(part);
    }
  }

  return {
    raw: der,
    tbs: tbs.raw,
    serialNumber,
    signatureAlgorithm,
    signature: bitStringBytes(signatureBits.value),
    issuer: issuer.raw,
    subject: subject.raw,
    notBefore: decodeTime(notBefore),
    notAfter: decodeTime(notAfter),
    spki: spki.raw,
    keyAlgorithm,
    curve,
    publicKey: bitStringBytes(keyBits.value),
    extensions,
    isCa,
    pathLength,
  };
}

/** The OID of an AlgorithmIdentifier, `SEQUENCE { algorithm OID, parameters }`, given its value. */
function algorithmOid(algorithmIdentifier: Uint8Array): string {
  return decodeOid(expectTag(derChildren(algorithmIdentifier)[0], TAG.OID, 'algorithm OID').value);
}

/** The bytes of a BIT STRING value. Its first octet counts unused trailing bits; only whole octets (0) are accepted. */
function bitStringBytes(value: Uint8Array): Uint8Array {
  if (value.length < 1 || value[0] !== 0) throw new Error('X.509: unsupported BIT STRING');
  return value.subarray(1);
}

/** Checks `certificate`'s signature against `issuer`'s public key. */
export async function isSignedBy(certificate: Certificate, issuer: Certificate): Promise<boolean> {
  const algorithm = SIGNATURE_ALGORITHMS[certificate.signatureAlgorithm];
  if (!algorithm) throw new Error('X.509: unsupported signature algorithm');
  if (algorithm.key !== issuer.keyAlgorithm) return false;
  if (issuer.keyAlgorithm === 'RSA') {
    // Attacker-supplied RSA keys with huge moduli or exponents make each check expensive.
    if (!isReasonableRsaKey(issuer.publicKey)) throw new Error('X.509: RSA key size or exponent out of range');
    const key = await crypto.subtle.importKey(
      'spki',
      src(issuer.spki),
      { name: 'RSASSA-PKCS1-v1_5', hash: algorithm.hash },
      false,
      ['verify'],
    );
    return crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      src(certificate.signature),
      src(certificate.tbs),
    );
  }
  const curve = issuer.curve!;
  const key = await importEcPublicKey(issuer.spki, curve.name);
  return verifyEcdsa(key, algorithm.hash, ecdsaDerToRaw(certificate.signature, curve.size), certificate.tbs);
}

/** RSAPublicKey with a modulus of at most 4096 bits and an odd exponent from 3 to 2^32 - 1. */
function isReasonableRsaKey(publicKey: Uint8Array): boolean {
  try {
    const [modulus, exponent, ...rest] = derChildren(expectTag(parseDer(publicKey), TAG.SEQUENCE, 'RSAPublicKey').value);
    let n = expectTag(modulus, TAG.INTEGER, 'modulus').value;
    let e = expectTag(exponent, TAG.INTEGER, 'publicExponent').value;
    if (rest.length > 0) return false;
    while (n.length > 1 && n[0] === 0) n = n.subarray(1);
    while (e.length > 1 && e[0] === 0) e = e.subarray(1);
    if (n.length > 512 || n.length < 128 || e.length > 4) return false;
    const value = e.reduce((total, byte) => total * 256 + byte, 0);
    return value >= 3 && value % 2 === 1;
  } catch {
    return false;
  }
}

/**
 * Attribute values of a distinguished name, keyed by attribute OID (e.g. 2.5.4.3 for CN).
 * A Name is a SEQUENCE of SETs of `{ type OID, value }`. Every value is read as UTF-8,
 * whatever its string type, and a type that appears twice keeps its last value.
 */
export function parseName(name: Uint8Array): Map<string, string> {
  const attributes = new Map<string, string>();
  for (const set of derChildren(expectTag(parseDer(name), TAG.SEQUENCE, 'Name').value)) {
    for (const attribute of derChildren(set.value)) {
      const [type, value] = derChildren(attribute.value);
      if (type?.tag === TAG.OID && value) attributes.set(decodeOid(type.value), nameDecoder.decode(value.value));
    }
  }
  return attributes;
}

/** Extracts the uncompressed EC point (65 bytes for P-256) from a SubjectPublicKeyInfo. */
export function ecPointFromSpki(spki: Uint8Array): Uint8Array {
  const [, keyBits] = derChildren(expectTag(parseDer(spki), TAG.SEQUENCE, 'SubjectPublicKeyInfo').value);
  return bitStringBytes(expectTag(keyBits, TAG.BIT_STRING, 'subjectPublicKey').value);
}

/** RFC 5280: a key may sign certificates unless a KeyUsage extension leaves out keyCertSign. */
function allowsCertificateSigning(certificate: Certificate): boolean {
  const keyUsage = certificate.extensions.get(OID_KEY_USAGE);
  if (!keyUsage) return true;
  const bits = expectTag(parseDer(keyUsage.value), TAG.BIT_STRING, 'KeyUsage').value;
  // bits[0] counts the unused bits of the last octet; keyCertSign is bit 5, i.e. 0x04 of the
  // first octet, which a lone octet with more than two unused bits does not reach.
  return bits.length >= 2 && bits[0] <= 7 && (bits.length > 2 || bits[0] <= 2) && (bits[1] & 0x04) !== 0;
}

/**
 * Validates `chain` (leaf first) up to the trusted `root`: issuer/subject linkage,
 * signatures, validity windows, CA flags, key usage, critical extensions and path
 * length constraints. Throws with a reason on the first failure.
 *
 * Used for App Attest. Android key attestation chains are checked separately, with
 * the leniency real devices need (see `verifyKeyAttestation`).
 */
export async function verifyCertificateChain(
  chain: Certificate[],
  root: Certificate,
  nowMs: number,
  clockSkewMs: number,
): Promise<void> {
  if (chain.length === 0 || chain.length > 4) throw new Error('certificate chain has an unexpected length');
  const path = [...chain];
  if (equalBytes(path[path.length - 1].raw, root.raw)) path.pop();
  path.push(root);
  if (path.length < 2) throw new Error('certificate chain has no leaf');

  // From the trust anchor down: a chain that does not lead to it fails at the first
  // signature check, however many certificates the attacker stacked below.
  const anchor = path[path.length - 1];
  if (nowMs < anchor.notBefore - clockSkewMs) throw new Error('certificate is not yet valid');
  if (nowMs > anchor.notAfter + clockSkewMs) throw new Error('certificate has expired');
  for (let i = path.length - 2; i >= 0; i--) {
    const certificate = path[i];
    if (nowMs < certificate.notBefore - clockSkewMs) throw new Error('certificate is not yet valid');
    if (nowMs > certificate.notAfter + clockSkewMs) throw new Error('certificate has expired');

    for (const [oid, extension] of certificate.extensions) {
      if (extension.critical && !UNDERSTOOD_CRITICAL_EXTENSIONS.has(oid)) {
        throw new Error(`certificate has an unsupported critical extension (${oid})`);
      }
    }
    const issuer = path[i + 1];
    if (!equalBytes(certificate.issuer, issuer.subject)) throw new Error('certificate issuer does not match');
    if (!issuer.isCa) throw new Error('issuing certificate is not a CA');
    if (!allowsCertificateSigning(issuer)) throw new Error('issuing certificate may not sign certificates');
    // pathLenConstraint counts the intermediates allowed below the issuer.
    if (issuer.pathLength !== undefined && issuer.pathLength < i) {
      throw new Error('certificate path length exceeded');
    }
    if (!(await isSignedBy(certificate, issuer))) throw new Error('certificate signature is invalid');
  }
}
