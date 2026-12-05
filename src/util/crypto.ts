// Thin wrappers over WebCrypto (`crypto.subtle`): hashing, randomness, ECDSA verification
// and the HMAC keys that sign challenges and HS256 tokens.

import { utf8 } from './bytes';

/** The curves of the EC keys this library verifies with. */
export type EcCurve = 'P-256' | 'P-384';
/** The hashes certificate and token signatures are made over. */
export type HashName = 'SHA-256' | 'SHA-384' | 'SHA-512';

// WebCrypto typings want ArrayBuffer-backed views; every array handled here is one.
export const src = (bytes: Uint8Array): NodeJS.BufferSource => bytes as NodeJS.BufferSource;

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', src(data)));
}

/** Cryptographically secure random bytes. */
export function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** Imports a SubjectPublicKeyInfo as an ECDSA verification key; rejects when it is not on `curve`. */
export function importEcPublicKey(spki: Uint8Array, curve: EcCurve): Promise<CryptoKey> {
  return crypto.subtle.importKey('spki', src(spki), { name: 'ECDSA', namedCurve: curve }, false, ['verify']);
}

/** Imports a P-256 public key given either as SubjectPublicKeyInfo or as a 65-byte uncompressed point. */
export function importP256PublicKey(key: Uint8Array): Promise<CryptoKey> {
  if (key.length === 65 && key[0] === 0x04) {
    return crypto.subtle.importKey('raw', src(key), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  }
  return importEcPublicKey(key, 'P-256');
}

/** `signature` is the fixed-width r||s form WebCrypto expects, not DER. */
export function verifyEcdsa(
  key: CryptoKey,
  hash: HashName,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  return crypto.subtle.verify({ name: 'ECDSA', hash }, key, src(signature), src(data));
}

/**
 * HMAC-SHA256 with key rotation: the first secret signs, every secret verifies.
 * Imported keys are cached after first use.
 */
export class HmacKeyRing {
  private readonly keys: (CryptoKey | undefined)[];

  constructor(private readonly secrets: string[]) {
    this.keys = secrets.map(() => undefined);
  }

  private async key(index: number): Promise<CryptoKey> {
    let key = this.keys[index];
    if (!key) {
      key = await crypto.subtle.importKey(
        'raw',
        src(utf8(this.secrets[index])),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign', 'verify'],
      );
      this.keys[index] = key;
    }
    return key;
  }

  /** HMAC-SHA256 with the first (current) secret. */
  async sign(data: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign('HMAC', await this.key(0), src(data)));
  }

  /** True when any configured secret produced `signature`. */
  async verify(signature: Uint8Array, data: Uint8Array): Promise<boolean> {
    for (let i = 0; i < this.secrets.length; i++) {
      if (await crypto.subtle.verify('HMAC', await this.key(i), src(signature), src(data))) return true;
    }
    return false;
  }
}
