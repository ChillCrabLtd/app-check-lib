// Authenticator data, the WebAuthn structure App Attest attestations and assertions sign:
//
//   offset  bytes  field
//   0       32     rpIdHash
//   32      1      flags
//   33      4      counter, big-endian
//   attestations only:
//   37      16     aaguid
//   53      2      credentialId length L, big-endian
//   55      L      credentialId
//   55 + L  ...    public key, a COSE key (CBOR)
//   then, in either, when present: Apple's extensions, a CBOR map

import { decodeCborFirst, type CborValue } from '../util/cbor';

/** Launch category of the attesting executable, as defined by Apple. 4 is the App Store, 2 TestFlight. */
export type ValidationCategory = number;

/** Apple's extensions to the authenticator data, when the OS provides them. */
export interface AuthenticatorExtensions {
  /** From `apple_validation_category_01`. */
  validationCategory?: ValidationCategory;
  /** From `apple_bundle_version_01`. */
  bundleVersion?: string;
}

export interface AuthenticatorData {
  /** SHA-256 of the App ID (`<teamId>.<bundleId>`). */
  rpIdHash: Uint8Array;
  /** Signature counter: 0 at attestation, then higher with each assertion. */
  counter: number;
  /** Present in attestations only. */
  aaguid?: Uint8Array;
  /** Present in attestations only. */
  credentialId?: Uint8Array;
  extensions: AuthenticatorExtensions;
}

const HEADER_LENGTH = 37; // rpIdHash(32) + flags(1) + counter(4)

/**
 * Parses WebAuthn-style authenticator data. Attestations carry the attested
 * credential block (aaguid, credentialId, COSE key); assertions stop after the counter.
 * Either may be followed by Apple's CBOR extensions map.
 */
export function parseAuthenticatorData(data: Uint8Array, kind: 'attestation' | 'assertion'): AuthenticatorData {
  if (data.length < HEADER_LENGTH) throw new Error('authenticator data is too short');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const result: AuthenticatorData = {
    rpIdHash: data.subarray(0, 32),
    counter: view.getUint32(33, false),
    extensions: {},
  };

  let offset = HEADER_LENGTH;
  if (kind === 'attestation') {
    if (data.length < 55) throw new Error('authenticator data has no attested credential');
    result.aaguid = data.subarray(37, 53);
    const credentialIdLength = view.getUint16(53, false);
    offset = 55 + credentialIdLength;
    if (offset > data.length) throw new Error('authenticator data is truncated');
    result.credentialId = data.subarray(55, offset);
  }

  // Everything after this point is informational; older OS versions omit it,
  // so a parse failure must not fail the attestation itself.
  try {
    if (kind === 'attestation') offset = decodeCborFirst(data, offset).end; // COSE public key
    if (offset < data.length) {
      const { value } = decodeCborFirst(data, offset);
      if (value instanceof Map) result.extensions = readExtensions(value);
    }
  } catch {
    // leave extensions empty
  }
  return result;
}

/** Reads the extensions this library reports, under either spelling of their keys. */
function readExtensions(map: Map<string | number, CborValue>): AuthenticatorExtensions {
  const extensions: AuthenticatorExtensions = {};
  const category = map.get('apple_validation_category_01') ?? map.get('validationCategory');
  if (typeof category === 'number') {
    extensions.validationCategory = category;
  } else if (category instanceof Uint8Array && category.length === 4) {
    // Encoded as a little-endian UInt32 byte string.
    extensions.validationCategory = new DataView(category.buffer, category.byteOffset, 4).getUint32(0, true);
  }
  const version = map.get('apple_bundle_version_01') ?? map.get('bundleVersion');
  if (typeof version === 'string') extensions.bundleVersion = version;
  return extensions;
}
