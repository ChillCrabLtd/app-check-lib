// App Attest assertions: signatures by an attested key, made without contacting Apple.

import { AppCheckError } from '../errors';
import { concatBytes, equalBytes, utf8 } from '../util/bytes';
import { decodeCbor } from '../util/cbor';
import { importP256PublicKey, sha256, verifyEcdsa } from '../util/crypto';
import { ecdsaDerToRaw } from '../util/der';
import { AttestationError } from './attestation';
import { parseAuthenticatorData, type AuthenticatorExtensions } from './authenticator-data';

export interface AssertionInput {
  /** The CBOR assertion object from `DCAppAttestService.generateAssertion`. */
  assertion: Uint8Array;
  /** SHA-256 of the client data the app passed to `generateAssertion`. */
  clientDataHash: Uint8Array;
  /** The attested key: SubjectPublicKeyInfo DER, or the 65-byte uncompressed point. */
  publicKey: Uint8Array;
  /** The App ID (`<teamId>.<bundleId>`) the key was attested for. */
  appId: string;
  /**
   * Counter from the last accepted assertion, 0 right after attestation: the assertion's
   * must be greater, which refuses replays. `null` skips that check, when the caller has
   * no state to compare against and refuses replays some other way. Required, so the
   * check is never skipped by leaving it out.
   */
  previousCounter: number | null;
}

export interface AssertionResult {
  /** Store this; the next assertion must exceed it. */
  counter: number;
  extensions: AuthenticatorExtensions;
}

/** Verifies an App Attest assertion against a previously attested key. No network, no Apple. */
export async function verifyAssertion(input: AssertionInput): Promise<AssertionResult> {
  const previous: unknown = input.previousCounter;
  if (previous !== null && !(typeof previous === 'number' && Number.isSafeInteger(previous) && previous >= 0)) {
    throw new AppCheckError('misconfigured', 'verifyAssertion needs previousCounter: the last accepted counter, or null to skip the replay check');
  }
  let signature: Uint8Array;
  let authenticatorData: Uint8Array;
  try {
    const object = decodeCbor(input.assertion);
    if (!(object instanceof Map)) throw new Error('not a map');
    const sig = object.get('signature');
    const data = object.get('authenticatorData');
    if (!(sig instanceof Uint8Array) || !(data instanceof Uint8Array)) throw new Error('missing fields');
    signature = ecdsaDerToRaw(sig, 32); // P-256: r and s are 32 bytes each
    authenticatorData = data;
  } catch (error) {
    throw new AttestationError(`assertion object is malformed: ${(error as Error).message}`);
  }

  // The device signs nonce = SHA-256(authenticatorData || clientDataHash); ECDSA then hashes it once more.
  const nonce = await sha256(concatBytes(authenticatorData, input.clientDataHash));
  const key = await importP256PublicKey(input.publicKey);
  if (!(await verifyEcdsa(key, 'SHA-256', signature, nonce))) {
    throw new AttestationError('assertion signature is invalid');
  }

  let parsed;
  try {
    parsed = parseAuthenticatorData(authenticatorData, 'assertion');
  } catch (error) {
    throw new AttestationError((error as Error).message);
  }
  if (!equalBytes(await sha256(utf8(input.appId)), parsed.rpIdHash)) {
    throw new AttestationError('assertion is for a different app');
  }
  if (input.previousCounter !== null && parsed.counter <= input.previousCounter) {
    throw new AttestationError('assertion counter did not increase (replayed assertion)');
  }
  return { counter: parsed.counter, extensions: parsed.extensions };
}
