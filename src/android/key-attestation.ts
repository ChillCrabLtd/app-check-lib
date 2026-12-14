// Android Keystore key attestation: validates the certificate chain of an attested key
// and reads the attestation extension (KeyDescription) of its leaf certificate.
// Extension schema: https://developer.android.com/privacy-and-security/security-key-attestation

import { AttestationError } from '../ios/attestation';
import { equalBytes, utf8Decode } from '../util/bytes';
import { TAG, decodeBoolean, decodeSmallInteger, derChildren, expectTag, parseDer, type DerElement } from '../util/der';
import { checkP256Point } from '../util/p256';
import { isSignedBy, parseCertificate, parseName, type Certificate } from '../util/x509';

// OIDs are paths in a global naming tree; `decodeOid` explains the numbering.

/**
 * The key attestation extension, whose value is the KeyDescription. Under 1.3.6.1.4.1,
 * IANA's private enterprise arc, 11129 is Google's enterprise number; Google assigned 2.1.17.
 */
const OID_KEY_DESCRIPTION = '1.3.6.1.4.1.11129.2.1.17';
/** serialNumber attribute of a distinguished name (X.520 attribute types are 2.5.4.x). Names factory intermediates. */
const OID_SERIAL_NUMBER = '2.5.4.5';
/** commonName (CN) attribute, e.g. "Droid CA2". */
const OID_COMMON_NAME = '2.5.4.3';
/** organizationName (O) attribute: "Google LLC" on Google's CAs, "TEE" or "StrongBox" on RKP attestation certificates. */
const OID_ORGANIZATION = '2.5.4.10';

/** Where a key lives: in the Android OS (`software`), the TEE, or a StrongBox secure element. */
export type SecurityLevel = 'software' | 'trusted-environment' | 'strongbox';
/**
 * Verified boot outcome: `verified` (locked bootloader, the manufacturer's OS),
 * `self-signed` (locked, an OS signed with a user-installed key), `unverified`
 * (unlocked bootloader: the OS can be anything), `failed` (verification failed).
 */
export type VerifiedBootState = 'verified' | 'self-signed' | 'unverified' | 'failed';

/** Indexed by the ASN.1 ENUMERATED value: Software (0), TrustedEnvironment (1), StrongBox (2). */
const SECURITY_LEVELS: SecurityLevel[] = ['software', 'trusted-environment', 'strongbox'];
/** Every verified boot state, indexed by the ENUMERATED value: Verified (0), SelfSigned (1), Unverified (2), Failed (3). */
export const BOOT_STATES: readonly VerifiedBootState[] = ['verified', 'self-signed', 'unverified', 'failed'];
/** KeyOrigin GENERATED: the key was created inside the secure hardware rather than imported. */
const ORIGIN_GENERATED = 0;

// AuthorizationList tag numbers. Each entry is `[n] EXPLICIT`, n being the KeyMint tag
// number of the authorization it holds (Tag::ORIGIN is 702, and so on).
const TAG_ORIGIN = 702;
const TAG_ROOT_OF_TRUST = 704;
const TAG_OS_VERSION = 705;
const TAG_OS_PATCH_LEVEL = 706;
const TAG_ATTESTATION_APPLICATION_ID = 709;

/** The device's boot state, as the secure hardware observed it. */
export interface RootOfTrust {
  /** Identifies the key that verified the OS; what `selfSignedBootKeys` lists for self-signed systems. */
  verifiedBootKey: Uint8Array;
  /** True when the bootloader is locked. */
  deviceLocked: boolean;
  verifiedBootState: VerifiedBootState;
}

/** The app that created the key, as the Android OS reports it. */
export interface AttestationApplicationId {
  /** The packages sharing the app's UID, with their version codes (-1 when unreadable). */
  packages: Array<{ name: string; version: number }>;
  /** SHA-256 digests of the app's signing certificates. */
  signatureDigests: Uint8Array[];
}

/** The authorizations this library reads from one of the KeyDescription's two lists. */
export interface AuthorizationList {
  /** 0 means the key was generated inside the secure hardware. */
  origin?: number;
  rootOfTrust?: RootOfTrust;
  /** e.g. 160000 for Android 16. */
  osVersion?: number;
  /** YYYYMM. */
  osPatchLevel?: number;
  attestationApplicationId?: AttestationApplicationId;
}

/** The parts of the key attestation extension this library evaluates. */
export interface KeyDescription {
  /** Version of the attestation schema, e.g. 400. */
  attestationVersion: number;
  /** Where the attestation was produced. */
  attestationSecurityLevel: SecurityLevel;
  /** Where the attested key is held. */
  keyMintSecurityLevel: SecurityLevel;
  /** What the app passed to `setAttestationChallenge`. */
  attestationChallenge: Uint8Array;
  /** Asserted by the Android OS; only as trustworthy as the boot state. */
  softwareEnforced: AuthorizationList;
  /** Asserted by the TEE or StrongBox. */
  hardwareEnforced: AuthorizationList;
}

export interface KeyAttestationInput {
  /** The certificate chain from `KeyStore.getCertificateChain()`, leaf first, DER. */
  chain: Uint8Array[];
  /** Trust anchors: Google's hardware attestation roots. */
  roots: Certificate[];
  /** Serial numbers from Google's attestation status list, in lowercase hex without leading zeros. */
  revokedSerials: ReadonlySet<string>;
  /** Current time, Unix milliseconds. */
  nowMs: number;
  /** Tolerated clock difference when checking validity periods, in milliseconds. */
  clockSkewMs: number;
}

export interface KeyAttestationResult {
  /** The attested key as SubjectPublicKeyInfo DER. */
  publicKey: Uint8Array;
  keyDescription: KeyDescription;
  /** How the device got its attestation key: burnt in at the factory, or Remote Key Provisioning. */
  provisioning: 'factory' | 'remote';
  /**
   * The security level the Google-signed part of the chain vouches for: the RKP
   * attestation certificate names it, factory chains only name StrongBox.
   * `undefined` when the chain makes no claim.
   */
  chainSecurityLevel?: SecurityLevel;
  /**
   * Serial numbers of the chain's certificates below the root, lowercase hex without
   * leading zeros. Keep them to check the key against later revocations.
   */
  chainSerials: string[];
}

/**
 * Validates an Android key attestation chain offline, mirroring Google's reference
 * verifier (github.com/android/keyattestation): the chain must lead to a Google
 * hardware attestation root, have exactly the shape of a factory- or remotely
 * provisioned chain, contain no revoked certificate, and carry the attestation
 * extension in the leaf only. Policy on the attested values is separate; see
 * `evaluateKeyDescription`.
 */
export async function verifyKeyAttestation(input: KeyAttestationInput): Promise<KeyAttestationResult> {
  let path: Certificate[];
  try {
    if (input.chain.length < 2 || input.chain.length > 8) throw new Error('unexpected chain length');
    path = input.chain.map(parseCertificate);
  } catch (error) {
    throw new AttestationError(`certificate chain is malformed: ${(error as Error).message}`);
  }
  // The device appends its copy of the root. It carries no trust: ours replaces it.
  const last = path[path.length - 1];
  if (equalBytes(last.issuer, last.subject)) path.pop();
  if (path.length < 2) throw new AttestationError('certificate chain is too short');
  // One copy of the root only: the CAs below it are each issued by another CA. (The leaf's
  // subject is whatever the app chose, which may happen to equal its issuer's.)
  if (path.slice(1).some((certificate) => equalBytes(certificate.issuer, certificate.subject))) {
    throw new AttestationError('certificate chain has a self-issued certificate below the root');
  }

  const top = path[path.length - 1];
  let anchored = false;
  for (const root of input.roots) {
    if (equalBytes(top.issuer, root.subject) && (await isSignedBy(top, root).catch(() => false))) {
      anchored = true;
      break;
    }
  }
  if (!anchored) {
    throw new AttestationError('chain does not lead to a Google hardware attestation root (software-backed key?)');
  }

  // Factory-provisioned attestation keys sit under an intermediate named by serial number,
  // remotely provisioned ones under Google's "Droid CA2". Factory certificates are allowed
  // to be expired; remotely provisioned ones are not.
  let provisioning: 'factory' | 'remote' | undefined;
  try {
    const name = parseName(top.subject);
    if (name.has(OID_SERIAL_NUMBER)) provisioning = 'factory';
    else if (name.get(OID_COMMON_NAME) === 'Droid CA2' && name.get(OID_ORGANIZATION) === 'Google LLC') provisioning = 'remote';
  } catch {
    // reported below
  }
  if (!provisioning) throw new AttestationError('attestation chain is of an unknown kind');
  // Each kind has one shape: root > intermediate > attestation key > leaf, with one more
  // Google CA when remotely provisioned. The leaf must sit directly under the device's
  // attestation key; a longer chain means it was signed by some other certified key
  // instead, whose holder can put anything into the attestation extension.
  if (path.length !== (provisioning === 'factory' ? 3 : 4)) {
    throw new AttestationError('certificate chain does not have the shape of a key attestation');
  }

  for (let i = path.length - 1; i >= 0; i--) {
    const certificate = path[i];
    const isLeaf = i === 0;
    if (i < path.length - 1) {
      const issuer = path[i + 1];
      if (!equalBytes(certificate.issuer, issuer.subject)) throw new AttestationError('certificate issuer does not match');
      let valid: boolean;
      try {
        valid = await isSignedBy(certificate, issuer);
      } catch (error) {
        throw new AttestationError(`certificate signature could not be checked: ${(error as Error).message}`);
      }
      if (!valid) throw new AttestationError('certificate signature is invalid');
    }
    // Keystore gives leaf certificates arbitrary validity periods, so only the issuers' are meaningful.
    if (!isLeaf) {
      if (input.nowMs < certificate.notBefore - input.clockSkewMs) {
        throw new AttestationError('attestation certificate is not yet valid');
      }
      if (provisioning === 'remote' && input.nowMs > certificate.notAfter + input.clockSkewMs) {
        throw new AttestationError('attestation certificate has expired');
      }
    }
    // Only the secure hardware issues this extension, and only to the key being attested.
    if (certificate.extensions.has(OID_KEY_DESCRIPTION) !== isLeaf) {
      throw new AttestationError(
        isLeaf ? 'leaf certificate has no attestation extension' : 'attestation extension found outside the leaf certificate',
      );
    }
    if (input.revokedSerials.has(serialHex(certificate.serialNumber))) {
      throw new AttestationError('an attestation certificate has been revoked');
    }
  }

  const leaf = path[0];
  if (leaf.curve?.name !== 'P-256') throw new AttestationError('attested key is not an EC P-256 key');
  try {
    checkP256Point(leaf.publicKey);
  } catch {
    throw new AttestationError('attested key is not an uncompressed point on P-256');
  }
  let keyDescription: KeyDescription;
  try {
    keyDescription = parseKeyDescription(leaf.extensions.get(OID_KEY_DESCRIPTION)!.value);
  } catch (error) {
    throw new AttestationError(`attestation extension is malformed: ${(error as Error).message}`);
  }
  return {
    publicKey: leaf.spki,
    keyDescription,
    provisioning,
    chainSecurityLevel: chainSecurityLevel(path, provisioning),
    chainSerials: path.map((certificate) => serialHex(certificate.serialNumber)),
  };
}

/**
 * As Google's reference verifier and CTS read it from the chain. `path` is leaf first,
 * without the root. RKP chains name the level in the organization (O) of the device's
 * attestation certificate, `path[1]`. Factory chains, if they say anything, only mention
 * StrongBox, in some attribute of `path[1]` or `path[2]` (e.g. title, 2.5.4.12, which some
 * devices set to "TEE" or "StrongBox").
 */
function chainSecurityLevel(path: Certificate[], provisioning: 'factory' | 'remote'): SecurityLevel | undefined {
  try {
    if (provisioning === 'remote') {
      const organization = parseName(path[1].subject).get(OID_ORGANIZATION);
      return organization === 'TEE' ? 'trusted-environment' : organization === 'StrongBox' ? 'strongbox' : 'software';
    }
    for (const certificate of [path[1], path[2]]) {
      for (const value of parseName(certificate.subject).values()) {
        if (value.toLowerCase().includes('strongbox')) return 'strongbox';
      }
    }
  } catch {
    // no claim
  }
  return undefined;
}

/**
 * A certificate serial number as the status list keys it: lowercase hex without leading
 * zeros. Some factory serials happen to consist of digits only; they are hex all the same.
 */
function serialHex(serial: Uint8Array): string {
  let hex = '';
  for (const byte of serial) hex += byte.toString(16).padStart(2, '0');
  return hex.replace(/^0+(?=.)/, '') || '0';
}

/** Whether any of `serials` (as in `chainSerials`) appears in the status list. */
export function anySerialRevoked(serials: readonly string[], revokedSerials: ReadonlySet<string>): boolean {
  return serials.some((hex) => revokedSerials.has(hex));
}

/**
 * Parses the DER value of the key attestation extension:
 *
 *     KeyDescription ::= SEQUENCE {
 *       attestationVersion        INTEGER,         -- fields[0]
 *       attestationSecurityLevel  SecurityLevel,   -- fields[1]
 *       keyMintVersion            INTEGER,         -- fields[2], not used
 *       keyMintSecurityLevel      SecurityLevel,   -- fields[3]
 *       attestationChallenge      OCTET STRING,    -- fields[4]
 *       uniqueId                  OCTET STRING,    -- fields[5], not used
 *       softwareEnforced          AuthorizationList,
 *       hardwareEnforced          AuthorizationList,
 *       ...                                         -- later versions may append fields
 *     }
 *
 * Throws when a field it reads is missing or malformed.
 */
export function parseKeyDescription(extensionValue: Uint8Array): KeyDescription {
  const fields = derChildren(expectTag(parseDer(extensionValue), TAG.SEQUENCE, 'KeyDescription').value);
  if (fields.length < 8) throw new Error('KeyDescription is incomplete');
  return {
    attestationVersion: decodeSmallInteger(expectTag(fields[0], TAG.INTEGER, 'attestationVersion')),
    attestationSecurityLevel: securityLevel(fields[1]),
    keyMintSecurityLevel: securityLevel(fields[3]),
    attestationChallenge: expectTag(fields[4], TAG.OCTET_STRING, 'attestationChallenge').value,
    softwareEnforced: parseAuthorizationList(fields[6]),
    hardwareEnforced: parseAuthorizationList(fields[7]),
  };
}

/** A SecurityLevel ENUMERATED, by name. */
function securityLevel(element: DerElement): SecurityLevel {
  const level = SECURITY_LEVELS[decodeSmallInteger(expectTag(element, TAG.ENUMERATED, 'SecurityLevel'))];
  if (!level) throw new Error('unknown security level');
  return level;
}

/** Reads the authorizations this library uses from an AuthorizationList and skips the others. */
function parseAuthorizationList(element: DerElement): AuthorizationList {
  const list: AuthorizationList = {};
  for (const entry of derChildren(expectTag(element, TAG.SEQUENCE, 'AuthorizationList').value)) {
    if ((entry.tag & 0xc0) !== 0x80) continue; // every entry is a context-specific [n] EXPLICIT
    switch (entry.tagNumber) {
      case TAG_ORIGIN:
        list.origin = decodeSmallInteger(parseDer(entry.value));
        break;
      case TAG_OS_VERSION:
        list.osVersion = decodeSmallInteger(parseDer(entry.value));
        break;
      case TAG_OS_PATCH_LEVEL:
        list.osPatchLevel = patchLevel(decodeSmallInteger(parseDer(entry.value)));
        break;
      case TAG_ROOT_OF_TRUST: {
        // SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN,
        //            verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING (when present) }
        const parts = derChildren(expectTag(parseDer(entry.value), TAG.SEQUENCE, 'RootOfTrust').value);
        const state = BOOT_STATES[decodeSmallInteger(expectTag(parts[2], TAG.ENUMERATED, 'verifiedBootState'))];
        if (!state) throw new Error('unknown verified boot state');
        list.rootOfTrust = {
          verifiedBootKey: expectTag(parts[0], TAG.OCTET_STRING, 'verifiedBootKey').value,
          deviceLocked: decodeBoolean(expectTag(parts[1], TAG.BOOLEAN, 'deviceLocked')),
          verifiedBootState: state,
        };
        break;
      }
      case TAG_ATTESTATION_APPLICATION_ID: {
        // An OCTET STRING wrapping SEQUENCE { SET OF { name, version }, SET OF digest }.
        const wrapped = expectTag(parseDer(entry.value), TAG.OCTET_STRING, 'attestationApplicationId').value;
        const [packages, digests] = derChildren(expectTag(parseDer(wrapped), TAG.SEQUENCE, 'AttestationApplicationId').value);
        list.attestationApplicationId = {
          packages: derChildren(expectTag(packages, TAG.SET, 'package infos').value).map((info) => {
            const [name, version] = derChildren(info.value);
            let versionCode = -1;
            try {
              versionCode = decodeSmallInteger(version);
            } catch {
              // informational only
            }
            return { name: utf8Decode(expectTag(name, TAG.OCTET_STRING, 'package name').value), version: versionCode };
          }),
          signatureDigests: derChildren(expectTag(digests, TAG.SET, 'signature digests').value).map(
            (digest) => expectTag(digest, TAG.OCTET_STRING, 'signature digest').value,
          ),
        };
        break;
      }
    }
  }
  return list;
}

/**
 * The part of the policy about the key itself, without the device and app checks:
 * the attestation challenge, a hardware security level the chain backs, and a key
 * generated inside the secure hardware. Returns the reason it fails, or `undefined`.
 */
export function evaluateHardwareKey(
  description: KeyDescription,
  policy: Pick<KeyAttestationPolicy, 'challenge' | 'requireStrongBox' | 'chainSecurityLevel'>,
): string | undefined {
  if (!equalBytes(description.attestationChallenge, policy.challenge)) {
    return 'attestation challenge does not match';
  }

  const level = description.keyMintSecurityLevel;
  if (description.attestationSecurityLevel !== level) return 'attestation and key security levels differ';
  if (level === 'software') return 'key is not hardware-backed';
  // StrongBox chains always say so; a TEE claiming StrongBox is caught here, and so is a
  // claim that nothing backs because the caller left out `chainSecurityLevel`.
  const chain = policy.chainSecurityLevel;
  if (level === 'strongbox' && chain !== 'strongbox') {
    return 'StrongBox claim is not backed by the certificate chain';
  }
  if (level === 'trusted-environment' && chain !== undefined && chain !== 'trusted-environment') {
    return 'security level does not match the certificate chain';
  }
  if (policy.requireStrongBox && level !== 'strongbox') return 'key is not in StrongBox';
  if (description.hardwareEnforced.origin !== ORIGIN_GENERATED) return 'key was not generated in secure hardware';
  return undefined;
}

/** YYYYMM; YYYYMMDD (as some firmware reports it) is cut to YYYYMM; anything else is dropped. */
function patchLevel(value: number): number | undefined {
  const text = String(value);
  const yyyymm = /^\d{8}$/.test(text) ? text.slice(0, 6) : text;
  return /^(19|20)\d\d(0[1-9]|1[0-2])$/.test(yyyymm) ? Number(yyyymm) : undefined;
}

export interface KeyAttestationPolicy {
  /** What the app passed to `setAttestationChallenge`. */
  challenge: Uint8Array;
  /** The package the key must have been created by. */
  packageName: string;
  /** Accepted signing certificate digests. */
  certificateDigests: Uint8Array[];
  /** Accepted verified boot states. */
  bootStates: VerifiedBootState[];
  /** Refuse keys not held in StrongBox. */
  requireStrongBox: boolean;
  /**
   * `verifiedBootKey` values (SHA-256 of the OS signing key) accepted for the
   * `'self-signed'` boot state. A self-signed OS reports the app identity itself, so
   * without this list anyone can build one that names your app: such devices are refused.
   */
  selfSignedBootKeys?: Uint8Array[];
  /** `chainSecurityLevel` from `verifyKeyAttestation`; a StrongBox claim must be backed by it, so without it StrongBox keys fail. */
  chainSecurityLevel?: SecurityLevel;
}

/** Returns the reason the attested key fails the policy, or `undefined` when it passes. */
export function evaluateKeyDescription(description: KeyDescription, policy: KeyAttestationPolicy): string | undefined {
  const key = evaluateHardwareKey(description, policy);
  if (key) return key;

  // Everything below must come from the secure hardware's own list.
  const rootOfTrust = description.hardwareEnforced.rootOfTrust;
  if (!rootOfTrust) return 'attestation has no root of trust';
  if (!policy.bootStates.includes(rootOfTrust.verifiedBootState)) {
    return `verified boot state is ${rootOfTrust.verifiedBootState}`;
  }
  if (rootOfTrust.verifiedBootState !== 'unverified' && !rootOfTrust.deviceLocked) return 'bootloader is unlocked';
  if (
    rootOfTrust.verifiedBootState === 'self-signed' &&
    !policy.selfSignedBootKeys?.some((key) => equalBytes(key, rootOfTrust.verifiedBootKey))
  ) {
    return 'self-signed OS is not signed with an accepted boot key';
  }

  // The app identity is reported by the OS, which the boot state above vouches for.
  const application = description.softwareEnforced.attestationApplicationId;
  if (!application) return 'attestation has no application ID';
  if (!application.packages.some((info) => info.name === policy.packageName)) {
    return 'key was created by a different package';
  }
  const signed = application.signatureDigests.some((digest) =>
    policy.certificateDigests.some((expected) => equalBytes(digest, expected)),
  );
  if (!signed) return 'app is not signed with an accepted certificate';
  return undefined;
}
