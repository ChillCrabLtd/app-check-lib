// Structural checks on P-256 keys that need no key import, so a wrongly formatted key in
// the configuration is reported when the service is created.

import { TAG, decodeOid, derChildren, expectTag, type DerElement } from './der';

/** id-ecPublicKey (ANSI X9.62): the algorithm of every EC key, whatever its curve. */
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
/** prime256v1 (ANSI X9.62), also known as secp256r1 and NIST P-256. */
const OID_P256 = '1.2.840.10045.3.1.7';

// P-256 (SEC 2): field prime and curve coefficient b (a = -3).
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
/** The order of the P-256 group: private scalars and signature values lie below it. */
export const P256_ORDER: bigint = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** Message of the error `checkP256Algorithm` throws for a key that spells out its curve parameters. */
export const EXPLICIT_CURVE_PARAMETERS: string = 'explicit curve parameters';

/** The AlgorithmIdentifier must be id-ecPublicKey with the named curve P-256. */
export function checkP256Algorithm(algorithm: DerElement | undefined): void {
  const [type, curve] = derChildren(expectTag(algorithm, TAG.SEQUENCE, 'AlgorithmIdentifier').value);
  if (decodeOid(expectTag(type, TAG.OID, 'algorithm').value) !== OID_EC_PUBLIC_KEY) throw new Error('not an EC key');
  if (curve?.tag === TAG.SEQUENCE) throw new Error(EXPLICIT_CURVE_PARAMETERS);
  if (decodeOid(expectTag(curve, TAG.OID, 'curve').value) !== OID_P256) throw new Error('not a P-256 key');
}

/** An uncompressed point that lies on P-256: y² = x³ - 3x + b (mod p). */
export function checkP256Point(point: Uint8Array): void {
  if (point.length !== 65 || point[0] !== 0x04) throw new Error('not an uncompressed P-256 point');
  const x = bigIntFromBytes(point.subarray(1, 33));
  const y = bigIntFromBytes(point.subarray(33));
  if (x >= P || y >= P || (y * y - (x * x * x - 3n * x + B)) % P !== 0n) throw new Error('point is not on P-256');
}

/** Big-endian unsigned bytes as a bigint. */
export function bigIntFromBytes(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}
