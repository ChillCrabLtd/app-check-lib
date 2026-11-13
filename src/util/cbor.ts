import { utf8Decode } from './bytes';

export type CborValue =
  | number
  | string
  | boolean
  | null
  | undefined
  | Uint8Array
  | CborValue[]
  | Map<string | number, CborValue>;

const MAX_DEPTH = 16;

/**
 * Minimal definite-length CBOR decoder covering what App Attest emits
 * (integers, byte/text strings, arrays, maps, simple values). Floats, bignums
 * and indefinite lengths are rejected rather than half-supported.
 */
export function decodeCborFirst(bytes: Uint8Array, offset = 0): { value: CborValue; end: number } {
  return decodeItem(bytes, offset, 0);
}

/** Decodes a single item and requires it to span the whole input. */
export function decodeCbor(bytes: Uint8Array): CborValue {
  const { value, end } = decodeItem(bytes, 0, 0);
  if (end !== bytes.length) throw new Error('CBOR: trailing bytes');
  return value;
}

function decodeItem(bytes: Uint8Array, offset: number, depth: number): { value: CborValue; end: number } {
  if (depth > MAX_DEPTH) throw new Error('CBOR: nesting too deep');
  if (offset >= bytes.length) throw new Error('CBOR: unexpected end');
  const initial = bytes[offset++];
  const major = initial >> 5;
  const info = initial & 0x1f;

  if (major === 7) {
    if (info === 20) return { value: false, end: offset };
    if (info === 21) return { value: true, end: offset };
    if (info === 22) return { value: null, end: offset };
    if (info === 23) return { value: undefined, end: offset };
    throw new Error('CBOR: unsupported simple or float value');
  }

  let argument: number;
  if (info < 24) {
    argument = info;
  } else if (info <= 27) {
    const size = 1 << (info - 24);
    if (offset + size > bytes.length) throw new Error('CBOR: unexpected end');
    argument = 0;
    for (let i = 0; i < size; i++) argument = argument * 256 + bytes[offset++];
    if (!Number.isSafeInteger(argument)) throw new Error('CBOR: integer too large');
  } else {
    throw new Error('CBOR: indefinite lengths are not supported');
  }

  switch (major) {
    case 0:
      return { value: argument, end: offset };
    case 1:
      return { value: -1 - argument, end: offset };
    case 2:
    case 3: {
      const end = offset + argument;
      if (end > bytes.length) throw new Error('CBOR: unexpected end');
      const slice = bytes.subarray(offset, end);
      return { value: major === 2 ? slice : utf8Decode(slice), end };
    }
    case 4: {
      if (argument > bytes.length - offset) throw new Error('CBOR: unexpected end');
      const items: CborValue[] = [];
      for (let i = 0; i < argument; i++) {
        const item = decodeItem(bytes, offset, depth + 1);
        items.push(item.value);
        offset = item.end;
      }
      return { value: items, end: offset };
    }
    case 5: {
      if (argument > bytes.length - offset) throw new Error('CBOR: unexpected end');
      const map = new Map<string | number, CborValue>();
      for (let i = 0; i < argument; i++) {
        const key = decodeItem(bytes, offset, depth + 1);
        if (typeof key.value !== 'string' && typeof key.value !== 'number') {
          throw new Error('CBOR: unsupported map key type');
        }
        // Keeping either copy of a repeated key would let two readers disagree (RFC 8949, 5.6).
        if (map.has(key.value)) throw new Error('CBOR: duplicate map key');
        const value = decodeItem(bytes, key.end, depth + 1);
        map.set(key.value, value.value);
        offset = value.end;
      }
      return { value: map, end: offset };
    }
    default:
      // Major type 6: a tag. The tag number carries no meaning here; decode what it wraps.
      return decodeItem(bytes, offset, depth + 1);
  }
}
