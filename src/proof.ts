import { parseAuthenticatorData } from './apple/authenticator-data';
import { AppCheckError } from './errors';
import type { VerifiedAppToken } from './token';
import { base64Decode, base64UrlEncode, concatBytes, equalBytes, utf8 } from './util/bytes';
import { decodeCbor } from './util/cbor';
import { importP256PublicKey, sha256, verifyEcdsa } from './util/crypto';
import { ecdsaDerToRaw } from './util/der';

const MAX_PROOF_LENGTH = 1024;

export interface ProofInput {
  /** The proof header value: `<timestamp>.<bodyDigest>.<signature>`. */
  proof: string | null | undefined;
  method: string;
  /** Path and query string exactly as requested, e.g. `/api/orders?page=2`. */
  path: string;
  /**
   * The request body, or a function that reads it; only consulted once the signature
   * checks out. Leave undefined to rely on the signed digest without comparing it to
   * the body (for streamed uploads the handler hashes itself).
   */
  body?: Uint8Array | null | (() => Promise<Uint8Array>);
}

/**
 * The exact string a client signs for one request. Lines: a version label, the
 * upper-case method, the path with query, the Unix timestamp, and the base64url
 * SHA-256 of the body (of zero bytes when there is none).
 */
export function createProofMessage(method: string, path: string, timestamp: number | string, bodyDigest: string): string {
  return `app-check-proof:v1\n${method.toUpperCase()}\n${path}\n${timestamp}\n${bodyDigest}`;
}

/**
 * Verifies that a request was signed by the device key the token is bound to.
 * A token copied off a device is useless without that hardware-held key.
 * Pure computation unless `body` has to be read.
 */
export async function verifyProof(
  token: VerifiedAppToken,
  input: ProofInput,
  options: { nowSeconds: number; maxAgeSeconds: number },
): Promise<void> {
  // A debug token is bound to a debug secret, not to a device key: there is nothing to prove.
  if (token.debug) return;
  if (!input.proof) throw new AppCheckError('proof_missing');

  const parts = input.proof.length <= MAX_PROOF_LENGTH ? input.proof.trim().split('.') : [];
  if (parts.length !== 3 || !/^\d{1,12}$/.test(parts[0])) throw new AppCheckError('proof_invalid', 'proof is malformed');
  const [timestampText, bodyDigest, signatureText] = parts;
  const timestamp = Number(timestampText);
  if (Math.abs(options.nowSeconds - timestamp) > options.maxAgeSeconds) {
    throw new AppCheckError('proof_invalid', 'proof timestamp is outside the accepted window');
  }

  let valid = false;
  try {
    const key = await importP256PublicKey(base64Decode(token.proofKey));
    const message = utf8(createProofMessage(input.method, input.path, timestampText, bodyDigest));
    const signature = base64Decode(signatureText);
    valid =
      token.platform === 'ios'
        ? await verifyAppAttestProof(key, token.appId, signature, message)
        : await verifyEcdsa(key, 'SHA-256', toRawSignature(signature), message);
  } catch {
    valid = false;
  }
  if (!valid) throw new AppCheckError('proof_invalid', 'proof signature is invalid');

  if (input.body !== undefined) {
    const body = typeof input.body === 'function' ? await input.body() : (input.body ?? new Uint8Array(0));
    let claimed: Uint8Array;
    try {
      claimed = base64Decode(bodyDigest);
    } catch {
      throw new AppCheckError('proof_invalid', 'proof is malformed');
    }
    if (!equalBytes(await sha256(body), claimed)) {
      throw new AppCheckError('proof_invalid', 'request body does not match the signed digest');
    }
  }
}

/** Digest to put in a proof for the given body. */
export async function proofBodyDigest(body?: Uint8Array | null): Promise<string> {
  return base64UrlEncode(await sha256(body ?? new Uint8Array(0)));
}

/** Android signs with java.security.Signature (DER); raw r||s is accepted too. */
function toRawSignature(signature: Uint8Array): Uint8Array {
  try {
    return ecdsaDerToRaw(signature, 32);
  } catch (error) {
    if (signature.length === 64) return signature;
    throw error;
  }
}

/**
 * On iOS the proof is an App Attest assertion whose client data is the proof message.
 * The assertion counter is not checked: that would need a storage read per request,
 * and the timestamp and request binding already bound what a replay can do.
 */
async function verifyAppAttestProof(key: CryptoKey, appId: string, assertion: Uint8Array, message: Uint8Array): Promise<boolean> {
  const object = decodeCbor(assertion);
  if (!(object instanceof Map)) return false;
  const signature = object.get('signature');
  const authenticatorData = object.get('authenticatorData');
  if (!(signature instanceof Uint8Array) || !(authenticatorData instanceof Uint8Array)) return false;
  const nonce = await sha256(concatBytes(authenticatorData, await sha256(message)));
  if (!(await verifyEcdsa(key, 'SHA-256', ecdsaDerToRaw(signature, 32), nonce))) return false;
  return equalBytes(parseAuthenticatorData(authenticatorData, 'assertion').rpIdHash, await sha256(utf8(appId)));
}
