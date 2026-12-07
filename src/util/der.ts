// Minimal reader for DER, the binary encoding of ASN.1 used by X.509 certificates, key
// files and Android's attestation extension. Every element is a TLV: an identifier octet
// (the tag), a length, then the value; a constructed element's value is more elements.

export interface DerElement {
  /** Identifier octet: class, constructed bit and (low) tag number. */
  tag: number;
  /** The tag number, decoded from the high-tag-number form when the identifier uses it. */
  tagNumber: number;
  /** The complete TLV. */
  raw: Uint8Array;
  /** The value octets only. */
  value: Uint8Array;
  /** Offset just past this element in the buffer it was read from. */
  end: number;
}

/**
 * Identifier octets of the universal types this library reads (ITU-T X.680, X.690).
 * SEQUENCE (16) and SET (17) are always constructed, so their octets include the
 * constructed bit 0x20: 0x30 and 0x31. Context-specific constructed tags `[n]`, as in
 * `[0] EXPLICIT`, are `0xa0 | n` and appear as literals where they are read.
 */
export const TAG = {
  BOOLEAN: 0x01,
  ENUMERATED: 0x0a,
  SET: 0x31,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  OID: 0x06,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
} as const;

/**
 * Reads the element that starts at `offset`.
 *
 * Identifier octet: bits 8-7 are the class (0x00 universal, 0x40 application, 0x80
 * context-specific, 0xc0 private), bit 6 (0x20) marks a constructed value, bits 5-1 are
 * the tag number, or 0x1f when the number follows in base-128 octets.
 * Length: a single octet below 0x80; otherwise `0x80 | n` followed by n big-endian
 * length octets (at most 4 here).
 */
export function readDer(buffer: Uint8Array, offset = 0): DerElement {
  let p = offset;
  if (p >= buffer.length) throw new Error('DER: unexpected end');
  const tag = buffer[p++];
  let tagNumber = tag & 0x1f;
  if (tagNumber === 0x1f) {
    // High-tag-number form, base 128 (Android's authorization lists use tags up to 7xx).
    tagNumber = 0;
    let octets = 0;
    for (;;) {
      if (p >= buffer.length || ++octets > 4) throw new Error('DER: bad tag');
      const octet = buffer[p++];
      tagNumber = tagNumber * 128 + (octet & 0x7f);
      if ((octet & 0x80) === 0) break;
    }
  }
  if (p >= buffer.length) throw new Error('DER: unexpected end');
  let length = buffer[p++];
  if (length & 0x80) {
    const octets = length & 0x7f;
    if (octets === 0 || octets > 4) throw new Error('DER: unsupported length encoding');
    if (p + octets > buffer.length) throw new Error('DER: unexpected end');
    length = 0;
    for (let i = 0; i < octets; i++) length = length * 256 + buffer[p++];
  }
  const end = p + length;
  if (end > buffer.length) throw new Error('DER: value overruns buffer');
  return { tag, tagNumber, raw: buffer.subarray(offset, end), value: buffer.subarray(p, end), end };
}

/** Reads one element that must span the whole buffer. */
export function parseDer(buffer: Uint8Array): DerElement {
  const element = readDer(buffer, 0);
  if (element.end !== buffer.length) throw new Error('DER: trailing bytes');
  return element;
}

/** Splits the value of a constructed element into its children. */
export function derChildren(value: Uint8Array): DerElement[] {
  const children: DerElement[] = [];
  let offset = 0;
  while (offset < value.length) {
    const child = readDer(value, offset);
    children.push(child);
    offset = child.end;
  }
  return children;
}

/** Returns `element` if its identifier octet is exactly `tag`; otherwise throws, naming `what`. */
export function expectTag(element: DerElement | undefined, tag: number, what: string): DerElement {
  if (!element || element.tag !== tag) throw new Error(`DER: expected ${what}`);
  return element;
}

/**
 * Decodes an OBJECT IDENTIFIER to dotted form, e.g. `2.5.4.3`.
 *
 * An OID is a path in one global tree of names (ITU-T X.660). Each number is an arc, and
 * whoever owns an arc assigns the numbers below it, so the numbers have no meaning of
 * their own: each is defined by the registry or standard of its parent arc. Arcs seen in
 * this library:
 *
 * - `2.5.4` X.500 attribute types (X.520), `2.5.29` X.509 certificate extensions;
 * - `1.2.840.<n>` organisations registered in the US: 10045 ANSI X9.62 (elliptic-curve
 *   cryptography), 113549 RSA Data Security (PKCS), 113635 Apple;
 * - `1.3.132` Certicom (SEC 2 curves);
 * - `1.3.6.1.4.1.<n>` private enterprise number n, assigned by IANA (11129 is Google).
 *
 * Encoding: the first two arcs share one value, 40 × first + second; then every value is
 * written in base 128, with the high bit set on each octet except its last.
 */
export function decodeOid(value: Uint8Array): string {
  const parts: number[] = [];
  let current = 0;
  let pending = false;
  for (const byte of value) {
    // One spelling per OID: no padded arcs, nothing past what a number holds exactly.
    if (!pending && byte === 0x80) throw new Error('DER: bad OID');
    current = current * 128 + (byte & 0x7f);
    if (!Number.isSafeInteger(current)) throw new Error('DER: bad OID');
    pending = (byte & 0x80) !== 0;
    if (!pending) {
      if (parts.length === 0) {
        // The first arc is 0, 1 or 2. After 0 or 1 the second is at most 39; after 2 it takes the rest.
        const first = Math.min(Math.floor(current / 40), 2);
        parts.push(first, current - first * 40);
      } else {
        parts.push(current);
      }
      current = 0;
    }
  }
  if (pending || parts.length === 0) throw new Error('DER: bad OID');
  return parts.join('.');
}

/** UTCTime / GeneralizedTime to epoch milliseconds. */
export function decodeTime(element: DerElement): number {
  let text = '';
  for (const byte of element.value) text += String.fromCharCode(byte);
  let match: RegExpMatchArray | null;
  let year: number;
  if (element.tag === TAG.UTC_TIME) {
    match = text.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!match) throw new Error('DER: bad UTCTime');
    // Two-digit years: 50-99 are 1950-1999, 00-49 are 2000-2049 (RFC 5280).
    const yy = Number(match[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (element.tag === TAG.GENERALIZED_TIME) {
    match = text.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!match) throw new Error('DER: bad GeneralizedTime');
    year = Number(match[1]);
  } else {
    throw new Error('DER: expected a time');
  }
  const [month, day, hour, minute, second] = match.slice(2).map(Number);
  const time = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  // Date.UTC rolls impossible values over (month 13, day 32) and maps years below 100 to 19xx.
  if (
    year < 100 ||
    time.getUTCMonth() !== month - 1 ||
    time.getUTCDate() !== day ||
    time.getUTCHours() !== hour ||
    time.getUTCMinutes() !== minute ||
    time.getUTCSeconds() !== second
  ) {
    throw new Error('DER: time is out of range');
  }
  return time.getTime();
}

/** BOOLEAN: exactly one octet, zero for false. */
export function decodeBoolean(element: DerElement): boolean {
  if (element.value.length !== 1) throw new Error('DER: bad BOOLEAN');
  return element.value[0] !== 0;
}

/**
 * Converts an ASN.1 `SEQUENCE { r INTEGER, s INTEGER }` ECDSA signature into the
 * fixed-width r||s form WebCrypto verifies. `size` is the curve's byte length.
 */
export function ecdsaDerToRaw(der: Uint8Array, size: number): Uint8Array {
  const sequence = expectTag(parseDer(der), TAG.SEQUENCE, 'ECDSA signature');
  const parts = derChildren(sequence.value);
  if (parts.length !== 2) throw new Error('DER: bad ECDSA signature');
  const out = new Uint8Array(size * 2);
  parts.forEach((part, index) => {
    let integer = expectTag(part, TAG.INTEGER, 'INTEGER').value;
    while (integer.length > size && integer[0] === 0) integer = integer.subarray(1);
    if (integer.length > size) throw new Error('DER: ECDSA integer too large');
    out.set(integer, index * size + size - integer.length);
  });
  return out;
}

/** Non-negative INTEGER / ENUMERATED of at most 6 octets (below 2^47), which a JS number holds exactly. */
export function decodeSmallInteger(element: DerElement): number {
  if (element.value.length === 0 || element.value.length > 6 || element.value[0] & 0x80) {
    throw new Error('DER: integer out of range');
  }
  return element.value.reduce((n, byte) => n * 256 + byte, 0);
}
