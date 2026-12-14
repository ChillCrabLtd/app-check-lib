// Byte helpers: UTF-8, base64 and base64url, PEM, concatenation and comparison.

const encoder = new TextEncoder();
// ignoreBOM keeps a leading U+FEFF in the result, so two different byte strings never decode alike.
const strictDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

/** Strict UTF-8 decoding: throws on bytes that are not valid UTF-8. */
export function utf8Decode(bytes: Uint8Array): string {
  return strictDecoder.decode(bytes);
}

/** A new array holding `parts` one after the other. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Length-checked comparison without early exit on the first differing byte. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Decodes base64 in either the standard or the URL-safe alphabet, padded or not.
 * Mobile platforms disagree on the default flavour, so inputs are accepted leniently
 * and always compared as bytes. Whitespace is ignored; padding counts only at the end.
 */
export function base64Decode(input: string): Uint8Array {
  const normalized = input.replace(/\s+/g, '').replace(/={1,2}$/, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]*$/.test(normalized) || normalized.length % 4 === 1) {
    throw new Error('invalid base64');
  }
  const binary = atob(normalized + '='.repeat((4 - (normalized.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/**
 * Decodes unpadded base64url and accepts only the one spelling `base64UrlEncode`
 * produces, for values this server issued itself (tokens, challenges): a string
 * that decodes is then also the only string that does.
 */
export function base64UrlDecodeStrict(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(input) || input.length % 4 === 1) throw new Error('invalid base64url');
  const bytes = base64Decode(input);
  if (base64UrlEncode(bytes) !== input) throw new Error('non-canonical base64url');
  return bytes;
}

/** Standard base64, padded. */
export function base64Encode(bytes: Uint8Array): string {
  let binary = '';
  // In chunks: spreading a large array into one fromCharCode call exceeds the argument limit.
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/** Unpadded base64url (RFC 4648): the form of tokens, challenges and key identifiers. */
export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Accepts a PEM block or bare base64 and returns the DER bytes. */
export function pemToDer(pem: string): Uint8Array {
  return base64Decode(pem.replace(/-----[A-Z0-9 ]+-----/g, ''));
}
