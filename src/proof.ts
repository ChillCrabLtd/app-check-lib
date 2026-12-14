// Request proofs: a signature by the token's device key over each API request (host,
// method, path, time, nonce, body digest and Authorization header), so a token is useless
// off its device.

import { parseAuthenticatorData } from './ios/authenticator-data';
import { AppCheckError } from './errors';
import type { VerifiedAppToken } from './token';
import { base64Decode, base64UrlEncode, concatBytes, equalBytes, utf8 } from './util/bytes';
import { decodeCbor } from './util/cbor';
import { importP256PublicKey, sha256, verifyEcdsa } from './util/crypto';
import { ecdsaDerToRaw } from './util/der';

/** Real proofs are a few hundred characters; longer input is refused unparsed. */
const MAX_PROOF_LENGTH = 1024;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
/** SHA-256 of zero bytes, as base64url: the digest of a request without a body, or without `Authorization`. */
const EMPTY_DIGEST = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU';
const EMPTY_DIGEST_BYTES = base64Decode(EMPTY_DIGEST);

/**
 * Imported device keys by `proofKey`, least recently used first. A device sends many
 * requests under one key, and importing it costs about a third of checking a proof.
 * Bounded: the least recently used key makes room for a new one.
 */
const deviceKeys = new Map<string, CryptoKey>();
const MAX_DEVICE_KEYS = 2048;
/** SHA-256 of each App ID seen in a token: what an assertion's `rpIdHash` must equal. */
const appIdHashes = new Map<string, Uint8Array>();
const MAX_APP_ID_HASHES = 64;

/**
 * An API request whose proof `verifyProof` checks. Of the headers, a proof signs only
 * `Authorization`, so a captured request cannot be sent again with another account's
 * credentials. Credentials in other headers, such as cookies, are not bound: keep them in
 * `Authorization` (or in the path, query or body, which are signed too).
 */
export interface ProofInput {
  /** The proof header value: `<timestamp>.<nonce>.<bodyDigest>.<signature>`. */
  proof: string | null | undefined;
  /**
   * The host the client sent the request to, with the port unless it is 80 or 443, e.g.
   * `api.example.com`: the `Host` header, or `new URL(request.url).host`. The proof must
   * be signed for it. Not needed with `proofHosts`, which is checked instead: set that
   * when a proxy rewrites `Host`, or when nothing in front of this service makes sure
   * requests for other hosts never reach it (whoever replays a proof also picks `Host`).
   */
  host?: string;
  /**
   * The HTTP method; any case. It must be the method the request is routed by: as other
   * headers are not signed, none (such as `X-HTTP-Method-Override`) may change it on routes
   * that check proofs.
   */
  method: string;
  /**
   * Path and query string exactly as requested, e.g. `/api/orders?page=2`. Likewise the one
   * the request is routed by, which no header (such as `X-Original-URL`) may change.
   */
  path: string;
  /**
   * The request body, compared with the digest the proof signs: its bytes, `null` when
   * there is none, or a function that reads it, called only once the signature checks out.
   * Required, so the comparison is never skipped by mistake. `'unchecked'` relies on the
   * signed digest without comparing it, for streamed uploads that the handler hashes
   * itself and compares with the digest in the proof header.
   */
  body: Uint8Array | null | (() => Promise<Uint8Array>) | 'unchecked';
  /**
   * The request's `Authorization` header, which the proof signs: `null` or `undefined` when
   * there is none. Required, like `body`, so it is never left out by mistake. It must be the
   * value the client sent (ASCII, as Node decodes other bytes differently): behind a gateway
   * that removes or replaces the header, pass the original value on to this service.
   */
  authorization: string | null | undefined;
}

/** What one request proof signs. */
export interface ProofMessageInput {
  /** Brought into canonical form with `canonicalProofHost`. */
  host: string;
  /** Upper-cased. */
  method: string;
  /** Path and query string exactly as requested. */
  path: string;
  /** Unix seconds on the server's clock. */
  timestamp: number | string;
  /** Random per request, base64url, 16 to 64 characters (clients send 16 random bytes). */
  nonce: string;
  /** Base64 or base64url SHA-256 of the body, exactly as sent in the proof header. */
  bodyDigest: string;
  /** `proofAuthorizationDigest` of the request's `Authorization` header. */
  authorizationDigest: string;
}

export interface ProofCheckOptions {
  /** Current time, Unix seconds. */
  nowSeconds: number;
  /** How far the proof's timestamp may be from `nowSeconds`, either way. */
  maxAgeSeconds: number;
  /** When set, the proof must be signed for one of these (canonical form), whatever `input.host` says. */
  hosts?: readonly string[];
  /**
   * Records a nonce of the token's device for `ttlSeconds` (until the proof could no longer
   * be accepted) and returns false when it was already recorded, to refuse replays.
   * Called only for a proof that is otherwise valid.
   */
  remember?: (deviceId: string, nonce: string, ttlSeconds: number) => Promise<boolean>;
}

/**
 * A host as proofs sign it: lower case, without a trailing dot, and without the port
 * when it is 80 or 443. IPv6 addresses keep their brackets.
 */
export function canonicalProofHost(host: string): string {
  const lower = host.trim().toLowerCase();
  const match = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(lower);
  if (!match) return lower;
  const name = match[1].endsWith('.') ? match[1].slice(0, -1) : match[1];
  const port = match[2];
  return port === undefined || port === '' || port === '80' || port === '443' ? name : `${name}:${port}`;
}

/**
 * The exact string a client signs for one request. Lines: a version label, the
 * canonical host, the upper-case method, the path with query, the Unix timestamp, the
 * nonce, the SHA-256 of the body (of zero bytes when there is none), and the SHA-256 of
 * the `Authorization` header (`proofAuthorizationDigest`).
 */
export function createProofMessage(input: ProofMessageInput): string {
  return [
    'app-check-proof:v1',
    canonicalProofHost(input.host),
    input.method.toUpperCase(),
    input.path,
    String(input.timestamp),
    input.nonce,
    input.bodyDigest,
    input.authorizationDigest,
  ].join('\n');
}

/**
 * Verifies that a request was signed by the device key the token is bound to.
 * A token copied off a device is useless without that hardware-held key.
 * Pure computation unless `body` has to be read or `remember` is given.
 */
export async function verifyProof(token: VerifiedAppToken, input: ProofInput, options: ProofCheckOptions): Promise<void> {
  // Checked first, so a call without the body fails with debug tokens too, during development.
  // Any kind of byte array will do: the point is not to forget the body.
  const { body } = input as { body: unknown };
  const bytes = ArrayBuffer.isView(body) || body instanceof ArrayBuffer;
  if (!(body === null || body === 'unchecked' || bytes || typeof body === 'function')) {
    throw new AppCheckError(
      'misconfigured',
      "verifyProof needs the request body: its bytes, null, a function that reads it, or 'unchecked'",
    );
  }
  // Present, even when undefined: Node gives undefined for a header that is not there.
  const { authorization } = input as { authorization: unknown };
  if (!('authorization' in input) || !(authorization === null || authorization === undefined || typeof authorization === 'string')) {
    throw new AppCheckError('misconfigured', 'verifyProof needs the Authorization header of the request: null when there is none');
  }
  // A debug token is bound to a debug secret, not to a device key: there is nothing to prove.
  if (token.debug) return;
  const proof: unknown = input.proof;
  if (proof === undefined || proof === null || proof === '') throw new AppCheckError('proof_missing');
  // Such as the array some frameworks give for a header sent twice.
  if (typeof proof !== 'string') throw new AppCheckError('proof_invalid', 'proof is malformed');

  const parts = proof.length <= MAX_PROOF_LENGTH ? proof.trim().split('.') : [];
  if (parts.length !== 4 || !/^\d{1,12}$/.test(parts[0]) || !NONCE_PATTERN.test(parts[1])) {
    throw new AppCheckError('proof_invalid', 'proof is malformed');
  }
  const [timestampText, nonce, bodyDigest, signatureText] = parts;
  const timestamp = Number(timestampText);
  if (Math.abs(options.nowSeconds - timestamp) > options.maxAgeSeconds) {
    throw new AppCheckError('proof_invalid', 'proof timestamp is outside the accepted window');
  }
  const requestHost = canonicalProofHost(typeof input.host === 'string' ? input.host : '');
  // With a list, the request's own host only decides which entry to try first.
  const hosts = options.hosts
    ? [...options.hosts].sort((a, b) => Number(b === requestHost) - Number(a === requestHost))
    : requestHost === ''
      ? []
      : [requestHost];
  if (hosts.length === 0) throw new AppCheckError('proof_invalid', 'request host is missing');

  const authorizationDigest = await proofAuthorizationDigest(input.authorization);
  let valid = false;
  try {
    const key = await deviceKey(token.proofKey);
    // Everything that does not depend on the host is read once, before the hosts are tried.
    const signed: SignedProof | undefined =
      token.platform === 'ios'
        ? await readAppAttestProof(base64Decode(signatureText), token.appId)
        : { signature: toRawSignature(base64Decode(signatureText)) };
    if (!signed) throw new Error('not an assertion for this app');
    const { signature, authenticatorData } = signed;
    for (const host of hosts) {
      const message = utf8(
        createProofMessage({
          host,
          method: input.method,
          path: input.path,
          timestamp: timestampText,
          nonce,
          bodyDigest,
          authorizationDigest,
        }),
      );
      // An App Attest key signs SHA-256(authenticatorData || SHA-256(client data)), the client
      // data being the proof message; ECDSA then hashes that once more.
      const data = authenticatorData ? await sha256(concatBytes(authenticatorData, await sha256(message))) : message;
      valid = await verifyEcdsa(key, 'SHA-256', signature, data);
      if (valid) break;
    }
  } catch {
    valid = false;
  }
  if (!valid) throw new AppCheckError('proof_invalid', 'proof signature is invalid');

  if (input.body !== 'unchecked') {
    const received = typeof input.body === 'function' ? await input.body() : (input.body ?? new Uint8Array(0));
    let claimed: Uint8Array;
    try {
      claimed = base64Decode(bodyDigest);
    } catch {
      throw new AppCheckError('proof_invalid', 'proof is malformed');
    }
    const actual = received.byteLength === 0 ? EMPTY_DIGEST_BYTES : await sha256(received);
    if (!equalBytes(actual, claimed)) {
      throw new AppCheckError('proof_invalid', 'request body does not match the signed digest');
    }
  }

  // A proof stays acceptable until its timestamp is maxAgeSeconds behind the clock.
  const ttlSeconds = timestamp + options.maxAgeSeconds - options.nowSeconds + 1;
  if (options.remember && !(await options.remember(token.deviceId, nonce, ttlSeconds))) {
    throw new AppCheckError('proof_invalid', 'proof was already used');
  }
}

/** Digest to put in a proof for the given body. */
export async function proofBodyDigest(body?: Uint8Array | null): Promise<string> {
  return body && body.byteLength > 0 ? base64UrlEncode(await sha256(body)) : EMPTY_DIGEST;
}

/**
 * The line a proof signs for the `Authorization` header: base64url (unpadded) SHA-256 of
 * its UTF-8 value without surrounding spaces and tabs, which HTTP does not keep. A request
 * without the header counts as an empty value. Clients compute it from the header they send.
 */
export async function proofAuthorizationDigest(authorization?: string | null): Promise<string> {
  const value = (authorization ?? '').replace(/^[ \t]+|[ \t]+$/g, '');
  return value === '' ? EMPTY_DIGEST : base64UrlEncode(await sha256(utf8(value)));
}

/** The token's device key, imported once for as long as the device stays among the most recent. */
async function deviceKey(proofKey: string): Promise<CryptoKey> {
  let key = deviceKeys.get(proofKey);
  if (key) {
    deviceKeys.delete(proofKey); // moved to the end: a Map lists its keys in insertion order
  } else {
    key = await importP256PublicKey(base64Decode(proofKey));
    if (deviceKeys.size >= MAX_DEVICE_KEYS) deviceKeys.delete(deviceKeys.keys().next().value!);
  }
  deviceKeys.set(proofKey, key);
  return key;
}

/** What a proof's last part holds, once decoded. */
interface SignedProof {
  /** Raw r||s. */
  signature: Uint8Array;
  /** iOS only: the authenticator data of the assertion the signature belongs to. */
  authenticatorData?: Uint8Array;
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
 * On iOS the proof is an App Attest assertion whose client data is the proof message:
 * returns its signature (raw r||s) and authenticator data, or `undefined` when it is not
 * an assertion for `appId`. That is checked here, before any signature is.
 * The assertion counter is not checked: that would need a storage write per request.
 * Replays are refused by nonce instead, with `oneTimeProofs`.
 */
async function readAppAttestProof(assertion: Uint8Array, appId: string): Promise<SignedProof | undefined> {
  const object = decodeCbor(assertion);
  if (!(object instanceof Map)) return undefined;
  const signature = object.get('signature');
  const authenticatorData = object.get('authenticatorData');
  if (!(signature instanceof Uint8Array) || !(authenticatorData instanceof Uint8Array)) return undefined;
  let appIdHash = appIdHashes.get(appId);
  if (!appIdHash) {
    appIdHash = await sha256(utf8(appId));
    if (appIdHashes.size >= MAX_APP_ID_HASHES) appIdHashes.clear();
    appIdHashes.set(appId, appIdHash);
  }
  if (!equalBytes(parseAuthenticatorData(authenticatorData, 'assertion').rpIdHash, appIdHash)) return undefined;
  return { signature: ecdsaDerToRaw(signature, 32), authenticatorData };
}
