import { describe, expect, it } from 'vitest';
import { APPLE_APP_ATTEST_ROOT_CA_PEM } from '../src/index';
import { readBytes } from '../src/util/body';
import { base64Decode, concatBytes, pemToDer } from '../src/util/bytes';
import { decodeCbor } from '../src/util/cbor';
import { settleWithin } from '../src/util/deadline';
import { derChildren, parseDer } from '../src/util/der';
import { parseCertificate } from '../src/util/x509';

const tooLarge = () => new Error('too large');
/** A request whose body arrives as the given chunks. */
function streamed(chunks: Uint8Array[]): Request {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
  return new Request('https://api.example.com/upload', { method: 'POST', body, duplex: 'half' } as RequestInit);
}

describe('readBytes', () => {
  it('joins a body that arrives in more chunks than a call takes arguments', async () => {
    const chunks = Array.from({ length: 150_000 }, (_, index) => Uint8Array.of(index & 0xff));
    const bytes = await readBytes(streamed(chunks), 1024 * 1024, tooLarge);
    expect(bytes.length).toBe(150_000);
    expect([bytes[0], bytes[255], bytes[256], bytes[149_999]]).toEqual([0, 255, 0, 149_999 & 0xff]);
  });

  it('skips empty chunks, however many, and returns a lone chunk as it came', async () => {
    const empty = Array.from({ length: 200_000 }, () => new Uint8Array(0));
    expect((await readBytes(streamed(empty), 16, tooLarge)).length).toBe(0);
    const only = Uint8Array.of(1, 2, 3);
    expect(await readBytes(streamed([new Uint8Array(0), only, new Uint8Array(0)]), 16, tooLarge)).toBe(only);
    expect([...(await readBytes(streamed([only, new Uint8Array(0), Uint8Array.of(4)]), 16, tooLarge))]).toEqual([1, 2, 3, 4]);
    expect([...only]).toEqual([1, 2, 3]); // the first chunk is not written to
  });

  it('stops at the limit', async () => {
    const chunks = Array.from({ length: 10 }, () => new Uint8Array(4));
    await expect(readBytes(streamed(chunks), 39, tooLarge)).rejects.toThrow('too large');
    expect((await readBytes(streamed(chunks), 40, tooLarge)).length).toBe(40);
    expect((await readBytes(new Request('https://api.example.com/'), 0, tooLarge)).length).toBe(0);
  });
});

describe('base64Decode', () => {
  it('takes either alphabet, padded or not, with whitespace', () => {
    for (const text of ['-_8=', '+/8=', '-_8', ' +/\n8= ']) expect([...base64Decode(text)]).toEqual([0xfb, 0xff]);
    expect([...base64Decode('AA==')]).toEqual([0]);
    expect(base64Decode('').length).toBe(0);
  });

  it('refuses padding anywhere but the end', () => {
    for (const text of ['AA=AA', '=AAA', 'AA===', 'A=A=', 'AAAA=AAAA']) expect(() => base64Decode(text), text).toThrow('invalid base64');
  });
});

describe('decodeCbor', () => {
  it('refuses integers a number cannot hold, and maps longer than their input', () => {
    expect(() => decodeCbor(Uint8Array.of(0x3b, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))).toThrow(/too large/);
    expect(decodeCbor(Uint8Array.of(0x3b, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe))).toBe(-Number.MAX_SAFE_INTEGER);
    // A map of two pairs needs at least four more bytes.
    expect(() => decodeCbor(Uint8Array.of(0xa2, 0x01, 0x02, 0x03))).toThrow(/unexpected end/);
    expect(decodeCbor(Uint8Array.of(0xa2, 0x01, 0x02, 0x03, 0x04))).toEqual(new Map([[1, 2], [3, 4]]));
  });
});

describe('settleWithin', () => {
  it('gives the value, or undefined once the time is up', async () => {
    await expect(settleWithin(Promise.resolve(7), 1000)).resolves.toEqual({ value: 7 });
    await expect(settleWithin(Promise.resolve(undefined), 1000)).resolves.toEqual({ value: undefined });
    await expect(settleWithin(new Promise<never>(() => undefined), 5)).resolves.toBeUndefined();
    await expect(settleWithin(new Promise<never>(() => undefined), -1)).resolves.toBeUndefined();
    await expect(settleWithin(Promise.reject(new Error('failed')), 1000)).rejects.toThrow('failed');
  });
});

describe('parseCertificate', () => {
  /** A DER element with the given identifier octet and contents. */
  function der(tag: number, ...contents: Uint8Array[]): Uint8Array {
    const value = concatBytes(...contents);
    const length = value.length < 0x80 ? [value.length] : value.length < 0x100 ? [0x81, value.length] : [0x82, value.length >> 8, value.length & 0xff];
    return concatBytes(Uint8Array.of(tag, ...length), value);
  }

  it('refuses a certificate with two extensions fields', () => {
    const [tbs, algorithm, signature] = derChildren(parseDer(pemToDer(APPLE_APP_ATTEST_ROOT_CA_PEM)).value);
    const fields = derChildren(tbs.value);
    const extensions = fields[fields.length - 1];
    expect(extensions.tag).toBe(0xa3);
    const rebuilt = (...extra: Uint8Array[]) => der(0x30, der(0x30, ...fields.map((field) => field.raw), ...extra), algorithm.raw, signature.raw);
    expect(parseCertificate(rebuilt()).extensions.size).toBeGreaterThan(0);
    // A second one with other extensions would otherwise be merged into the first.
    const other = der(0xa3, der(0x30, der(0x30, der(0x06, Uint8Array.of(0x55, 0x1d, 0x25)), der(0x04, der(0x30)))));
    expect(() => parseCertificate(rebuilt(other))).toThrow(/duplicate extensions field/);
    expect(() => parseCertificate(rebuilt(extensions.raw))).toThrow(/duplicate/);
  });
});
