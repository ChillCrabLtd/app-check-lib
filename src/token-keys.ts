// Token signing keys: HS256 with the shared secrets, or ES256 with a P-256 key pair
// (`tokenKeys`), including the checks that catch a wrongly formatted key at startup.

import type { TokenKeysConfig } from './config';
import { AppCheckError } from './errors';
import { base64UrlEncode, pemToDer, utf8 } from './util/bytes';
import { type HmacKeyRing, sha256, src } from './util/crypto';
import { TAG, decodeOid, derChildren, expectTag, parseDer, type DerElement } from './util/der';
import { ecPointFromSpki } from './util/x509';

/** id-ecPublicKey (ANSI X9.62): the algorithm of every EC key, whatever its curve. */
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
/** prime256v1 (ANSI X9.62), also known as secp256r1 and NIST P-256. */
const OID_P256 = '1.2.840.10045.3.1.7';
/** Header of HS256 tokens; constant, as they name no key. */
const HS256_HEADER = base64UrlEncode(utf8('{"alg":"HS256","typ":"JWT"}'));
/** Error message for a key that spells out its curve parameters, which `hint` explains how to fix. */
const EXPLICIT_PARAMETERS = 'explicit curve parameters';

// P-256 (SEC 2): field prime, curve coefficient b (a = -3), and group order.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/**
 * How tokens are signed and checked. The algorithm comes from the configuration, never
 * from a token: a server set up for one refuses tokens of the other.
 */
export interface TokenKeys {
  readonly algorithm: 'HS256' | 'ES256';
  /** The encoded JOSE header of the tokens this instance issues. */
  header(): Promise<string>;
  sign(data: Uint8Array): Promise<Uint8Array>;
  /** `header` is the token's decoded header, untrusted; its `alg` was already checked. */
  verify(header: Record<string, unknown>, signature: Uint8Array, data: Uint8Array): Promise<boolean>;
}

/** HS256 with the configured secrets: whoever can verify a token can also make one. */
export class HmacTokenKeys implements TokenKeys {
  readonly algorithm: 'HS256' = 'HS256';

  constructor(private readonly ring: HmacKeyRing) {}

  async header(): Promise<string> {
    return HS256_HEADER;
  }

  sign(data: Uint8Array): Promise<Uint8Array> {
    return this.ring.sign(data);
  }

  verify(_header: Record<string, unknown>, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
    return this.ring.verify(signature, data);
  }
}

interface LoadedEcKeys {
  /** The private key and the encoded header that names it; absent on a verify-only service. */
  signing?: { key: CryptoKey; header: string };
  /** By `kid`: the RFC 7638 thumbprint of the public key. */
  verifying: Map<string, CryptoKey>;
}

/**
 * ES256 with a P-256 key pair: services holding only the public key can verify tokens
 * but not make them. Keys are checked for shape up front and imported on first use.
 */
export class EcTokenKeys implements TokenKeys {
  readonly algorithm: 'ES256' = 'ES256';
  private readonly privateKey?: Uint8Array;
  private readonly publicKeys: Uint8Array[];
  private loaded?: Promise<LoadedEcKeys>;

  constructor(config: TokenKeysConfig) {
    if (config === null || typeof config !== 'object') {
      throw new AppCheckError('misconfigured', 'tokenKeys must be an object with privateKey and/or publicKeys');
    }
    if (config.privateKey !== undefined) this.privateKey = parsePkcs8(config.privateKey);
    const publicKeys = config.publicKeys ?? [];
    if (!Array.isArray(publicKeys)) throw new AppCheckError('misconfigured', 'tokenKeys.publicKeys must be an array of PEM strings');
    this.publicKeys = publicKeys.map((pem, index) => parseSpki(pem, `tokenKeys.publicKeys[${index}]`));
    if (!this.privateKey && this.publicKeys.length === 0) {
      throw new AppCheckError('misconfigured', 'tokenKeys needs a privateKey, publicKeys, or both');
    }
  }

  /** False on a service that only verifies tokens. */
  get canSign(): boolean {
    return this.privateKey !== undefined;
  }

  async header(): Promise<string> {
    return (await this.signingKey()).header;
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    const { key } = await this.signingKey();
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, src(data)));
    // (r, n - s) verifies as well as (r, s); always issuing the low one gives every token one spelling.
    // The signature is r || s, 32 bytes each.
    const s = toBigInt(signature.subarray(32));
    if (s > N / 2n) signature.set(fromBigInt(N - s), 32);
    return signature;
  }

  async verify(header: Record<string, unknown>, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
    // `kid` only picks among the configured keys; a token cannot bring its own.
    const key = typeof header.kid === 'string' ? (await this.load()).verifying.get(header.kid) : undefined;
    if (!key || signature.length !== 64 || toBigInt(signature.subarray(32)) > N / 2n) return false;
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, src(signature), src(data));
  }

  private async signingKey(): Promise<{ key: CryptoKey; header: string }> {
    const signing = (await this.load()).signing;
    if (!signing) throw new AppCheckError('misconfigured', 'tokenKeys.privateKey is required to issue tokens');
    return signing;
  }

  private load(): Promise<LoadedEcKeys> {
    this.loaded ??= this.import().catch((error: unknown) => {
      throw new AppCheckError('misconfigured', 'tokenKeys could not be imported', { cause: error });
    });
    return this.loaded;
  }

  private async import(): Promise<LoadedEcKeys> {
    const verifying = new Map<string, CryptoKey>();
    let signing: LoadedEcKeys['signing'];
    const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
    if (this.privateKey) {
      const key = await crypto.subtle.importKey('pkcs8', src(this.privateKey), algorithm, true, ['sign']);
      // The public half, which also verifies this instance's own tokens.
      const { x, y } = await crypto.subtle.exportKey('jwk', key);
      if (typeof x !== 'string' || typeof y !== 'string') throw new Error('private key has no public point');
      const kid = await thumbprint(x, y);
      const header = base64UrlEncode(utf8(JSON.stringify({ alg: 'ES256', kid, typ: 'JWT' })));
      signing = { key: await crypto.subtle.importKey('pkcs8', src(this.privateKey), algorithm, false, ['sign']), header };
      verifying.set(kid, await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y }, algorithm, false, ['verify']));
    }
    for (const spki of this.publicKeys) {
      const point = ecPointFromSpki(spki);
      const kid = await thumbprint(base64UrlEncode(point.subarray(1, 33)), base64UrlEncode(point.subarray(33, 65)));
      verifying.set(kid, await crypto.subtle.importKey('spki', src(spki), algorithm, false, ['verify']));
    }
    return { signing, verifying };
  }
}

/** RFC 7638 JWK thumbprint of a P-256 public key, base64url. */
async function thumbprint(x: string, y: string): Promise<string> {
  return base64UrlEncode(await sha256(utf8(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`)));
}

/**
 * Checks everything about the private key that can be checked without importing it:
 * the structure, the curve, the scalar's range, and the embedded public point if any.
 */
function parsePkcs8(pem: string): Uint8Array {
  const name = 'tokenKeys.privateKey';
  if (typeof pem !== 'string') throw new AppCheckError('misconfigured', `${name} must be a PEM string`);
  if (/BEGIN (EC|ENCRYPTED) PRIVATE KEY/.test(pem)) {
    throw new AppCheckError(
      'misconfigured',
      `${name} must be an unencrypted PKCS #8 key ("BEGIN PRIVATE KEY"); convert it with \`openssl pkcs8 -topk8 -nocrypt\``,
    );
  }
  try {
    const der = pemToDer(unescapeNewlines(pem));
    // PKCS #8 PrivateKeyInfo (RFC 5208): version 0, the algorithm, the key in an OCTET STRING.
    const [version, algorithm, key] = derChildren(expectTag(parseDer(der), TAG.SEQUENCE, 'PrivateKeyInfo').value);
    if (expectTag(version, TAG.INTEGER, 'version').value.join() !== '0') throw new Error('unsupported version');
    checkP256(algorithm);
    // RFC 5915 ECPrivateKey: version 1, the scalar, optional parameters, optional public key.
    const [ecVersion, scalar, ...rest] = derChildren(
      expectTag(parseDer(expectTag(key, TAG.OCTET_STRING, 'privateKey').value), TAG.SEQUENCE, 'ECPrivateKey').value,
    );
    if (expectTag(ecVersion, TAG.INTEGER, 'version').value.join() !== '1') throw new Error('unsupported ECPrivateKey version');
    const d = toBigInt(expectTag(scalar, TAG.OCTET_STRING, 'privateKey').value);
    if (d < 1n || d >= N) throw new Error('private scalar out of range');
    const publicKey = rest.find((element) => element.tag === 0xa1); // [1] publicKey
    if (publicKey) {
      const bits = expectTag(parseDer(publicKey.value), TAG.BIT_STRING, 'publicKey').value;
      checkPoint(bits.subarray(1));
    }
    return der;
  } catch (error) {
    throw new AppCheckError('misconfigured', `${name} must be a P-256 private key in PKCS #8 PEM${hint(error)}`, { cause: error });
  }
}

/** Checks a public key PEM: SubjectPublicKeyInfo of a valid P-256 point. Returns the DER; `name` labels errors. */
function parseSpki(pem: string, name: string): Uint8Array {
  if (typeof pem !== 'string') throw new AppCheckError('misconfigured', `${name} must be a PEM string`);
  try {
    const der = pemToDer(unescapeNewlines(pem));
    const [algorithm] = derChildren(expectTag(parseDer(der), TAG.SEQUENCE, 'SubjectPublicKeyInfo').value);
    checkP256(algorithm);
    checkPoint(ecPointFromSpki(der));
    return der;
  } catch (error) {
    throw new AppCheckError('misconfigured', `${name} must be a P-256 public key in SPKI PEM ("BEGIN PUBLIC KEY")${hint(error)}`, {
      cause: error,
    });
  }
}

/** The AlgorithmIdentifier must be id-ecPublicKey with the named curve P-256. */
function checkP256(algorithm: DerElement | undefined): void {
  const [type, curve] = derChildren(expectTag(algorithm, TAG.SEQUENCE, 'AlgorithmIdentifier').value);
  if (decodeOid(expectTag(type, TAG.OID, 'algorithm').value) !== OID_EC_PUBLIC_KEY) throw new Error('not an EC key');
  if (curve?.tag === TAG.SEQUENCE) throw new Error(EXPLICIT_PARAMETERS);
  if (decodeOid(expectTag(curve, TAG.OID, 'curve').value) !== OID_P256) throw new Error('not a P-256 key');
}

/** An uncompressed point that lies on P-256: y² = x³ - 3x + b (mod p). */
function checkPoint(point: Uint8Array): void {
  if (point.length !== 65 || point[0] !== 0x04) throw new Error('not an uncompressed P-256 point');
  const x = toBigInt(point.subarray(1, 33));
  const y = toBigInt(point.subarray(33));
  if (x >= P || y >= P || (y * y - (x * x * x - 3n * x + B)) % P !== 0n) throw new Error('point is not on P-256');
}

/** Advice appended to the `misconfigured` message for errors that have one. */
function hint(error: unknown): string {
  return error instanceof Error && error.message === EXPLICIT_PARAMETERS
    ? '; this key spells out the curve parameters: generate it with `-pkeyopt ec_param_enc:named_curve`'
    : '';
}

/** Multi-line values stored in a single-line environment variable often arrive with `\n` escapes. */
function unescapeNewlines(pem: string): string {
  return pem.replace(/\\n/g, '\n');
}

/** Big-endian unsigned bytes as a bigint. */
function toBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

/** A bigint below 2^256 as 32 big-endian bytes. */
function fromBigInt(value: bigint): Uint8Array {
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--, value >>= 8n) bytes[i] = Number(value & 0xffn);
  return bytes;
}
