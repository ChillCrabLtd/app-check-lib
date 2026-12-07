import 'reflect-metadata'; // before @peculiar/x509, which needs it at load time
import * as x509 from '@peculiar/x509';
import type { webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { verifyAttestation } from '../src/ios/attestation';
import { APPLE_APP_ATTEST_ROOT_CA_PEM } from '../src/ios/root-ca';
import { base64Decode, pemToDer, utf8 } from '../src/util/bytes';
import { decodeCbor } from '../src/util/cbor';
import { importEcPublicKey, sha256, verifyEcdsa } from '../src/util/crypto';
import { decodeOid, decodeSmallInteger, ecdsaDerToRaw, parseDer } from '../src/util/der';
import { isSignedBy, parseCertificate, verifyCertificateChain } from '../src/util/x509';
import sample from './fixtures/apple-attestation-sample.json';
import { cborEncode, createFakeApple, createTestChain } from './helpers';

const root = parseCertificate(pemToDer(APPLE_APP_ATTEST_ROOT_CA_PEM));

describe('Apple App Attest root CA', () => {
  it('is the genuine self-signed P-384 root', async () => {
    expect(root.curve?.name).toBe('P-384');
    expect(root.isCa).toBe(true);
    expect(new Date(root.notAfter).toISOString()).toBe('2045-03-15T00:00:00.000Z');
    const fingerprint = [...(await sha256(root.raw))].map((b) => b.toString(16).padStart(2, '0')).join('');
    expect(fingerprint).toBe('1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932');
    const key = await importEcPublicKey(root.spki, 'P-384');
    expect(await verifyEcdsa(key, 'SHA-384', ecdsaDerToRaw(root.signature, 48), root.tbs)).toBe(true);
  });
});

// The sample attestation object Apple publishes in its "Attestation Object Validation Guide":
// a real attestation signed by the real App Attest CA.
describe("Apple's published sample attestation", () => {
  const input = async (overrides: Record<string, unknown> = {}) => ({
    attestation: base64Decode(sample.attestation),
    keyId: base64Decode(sample.keyId),
    // Apple's sample app handed the raw challenge to attestKey as its clientDataHash.
    clientDataHash: utf8(sample.challenge),
    appIds: [`${sample.teamId}.${sample.bundleId}`],
    allowDevelopment: false,
    root,
    nowMs: Date.parse(sample.validAt),
    clockSkewMs: 60_000,
    ...overrides,
  });

  it('verifies against the real root', async () => {
    const result = await verifyAttestation(await input());
    expect(result.appId).toBe('1234567890.com.example.myapp');
    expect(result.environment).toBe('production');
    expect(result.extensions.validationCategory).toBe(1);
    expect(result.extensions.bundleVersion).toBe('1');
    expect(result.receipt?.length).toBeGreaterThan(1000);
    // The returned key is importable as SPKI, ready for assertion checks.
    await expect(importEcPublicKey(result.publicKey, 'P-256')).resolves.toBeDefined();
  });

  it('rejects it once the credential certificate has expired', async () => {
    await expect(verifyAttestation(await input({ nowMs: Date.parse('2026-06-01T00:00:00Z') }))).rejects.toThrow(/expired/);
  });

  it('rejects a different challenge', async () => {
    await expect(verifyAttestation(await input({ clientDataHash: await sha256(utf8('another challenge')) }))).rejects.toThrow(
      /nonce/,
    );
  });

  it('rejects a different app', async () => {
    await expect(verifyAttestation(await input({ appIds: ['1234567890.com.example.other'] }))).rejects.toThrow(/different app/);
  });

  it('rejects a different key identifier', async () => {
    const keyId = base64Decode(sample.keyId);
    keyId[0] ^= 1;
    await expect(verifyAttestation(await input({ keyId }))).rejects.toThrow(/key identifier/);
  });

  it('rejects a tampered attestation', async () => {
    const attestation = base64Decode(sample.attestation);
    attestation[attestation.length - 40] ^= 1; // inside authData
    await expect(verifyAttestation(await input({ attestation }))).rejects.toThrow();
  });

  it('is rejected under a root other than Apple\'s', async () => {
    const fake = await createFakeApple();
    const otherRoot = parseCertificate(pemToDer(fake.rootPem));
    await expect(verifyAttestation(await input({ root: otherRoot }))).rejects.toThrow(/certificate chain rejected/);
  });

  it('rejects an x5c that is not exactly credential certificate + intermediate', async () => {
    const object = decodeCbor(base64Decode(sample.attestation)) as Map<string, any>;
    const statement = object.get('attStmt') as Map<string, any>;
    const x5c = statement.get('x5c') as Uint8Array[];
    expect(x5c).toHaveLength(2);
    for (const variant of [[x5c[0]], [x5c[0], x5c[1], x5c[1]], [x5c[0], x5c[1], root.raw]]) {
      const tampered = cborEncode({ ...Object.fromEntries(object), attStmt: { ...Object.fromEntries(statement), x5c: variant } });
      await expect(verifyAttestation(await input({ attestation: tampered }))).rejects.toThrow(/x5c/);
    }
  });

  it('rejects an attestation object that repeats a key', async () => {
    // The sample's top-level map with a fourth entry repeating `fmt`: a reader keeping either copy
    // could disagree with one keeping the other, so the object is refused outright.
    const original = base64Decode(sample.attestation);
    expect(original[0]).toBe(0xa3); // map of three entries
    const repeated = Uint8Array.from([0xa4, ...original.subarray(1), ...cborEncode('fmt'), ...cborEncode('apple-appattest')]);
    expect(() => decodeCbor(repeated)).toThrow(/duplicate map key/);
    await expect(verifyAttestation(await input({ attestation: repeated }))).rejects.toThrow(/malformed/);
  });
});

describe('certificate path validation', () => {
  const validate = async (built: { root: Uint8Array; chain: Uint8Array[] }) =>
    verifyCertificateChain(built.chain.map(parseCertificate), parseCertificate(built.root), Date.now(), 60_000);

  it('accepts a well-formed chain, with or without KeyUsage on the issuer', async () => {
    await expect(validate(await createTestChain())).resolves.toBeUndefined();
    const flags = x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign;
    await expect(validate(await createTestChain({ intermediateKeyUsage: flags }))).resolves.toBeUndefined();
  });

  it('rejects an issuer whose KeyUsage does not include keyCertSign', async () => {
    const built = await createTestChain({ intermediateKeyUsage: x509.KeyUsageFlags.digitalSignature });
    await expect(validate(built)).rejects.toThrow(/may not sign certificates/);
  });

  it('refuses RSA issuers with an oversized modulus or exponent before doing the expensive check', async () => {
    const keys = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as webcrypto.CryptoKeyPair;
    const issuer = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: '01',
      name: 'CN=RSA Issuer',
      notBefore: new Date(Date.now() - 86_400_000),
      notAfter: new Date(Date.now() + 86_400_000),
      signingAlgorithm: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      keys,
      extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
    });
    const certificate = parseCertificate(new Uint8Array(issuer.rawData));
    await expect(isSignedBy(certificate, certificate)).resolves.toBe(true);

    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }, hand-built.
    const integer = (bytes: number[]) => [0x02, ...derLength(bytes.length), ...bytes];
    const derLength = (n: number) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
    const rsaKey = (modulusBytes: number, exponent: number[]) => {
      const body = [...integer([0, 0xc5, ...new Array(modulusBytes - 1).fill(0x11)]), ...integer(exponent)];
      return Uint8Array.from([0x30, ...derLength(body.length), ...body]);
    };
    for (const publicKey of [rsaKey(256, [1, 0, 0, 0, 1]), rsaKey(1024, [1, 0, 1]), rsaKey(256, [2])]) {
      await expect(isSignedBy(certificate, { ...certificate, publicKey })).rejects.toThrow(/RSA key size or exponent/);
    }
  });

  it('rejects a critical extension it does not understand', async () => {
    const built = await createTestChain({ leafCriticalExtension: '1.3.6.1.4.1.99999.1' });
    await expect(validate(built)).rejects.toThrow(/unsupported critical extension/);
  });
});

describe('DER numbers', () => {
  /** Base-128 octets of one OID arc. */
  const arc = (value: bigint) => {
    const octets: number[] = [];
    for (let rest = value; octets.length === 0 || rest > 0n; rest >>= 7n) octets.unshift(Number(rest & 0x7fn) | (octets.length ? 0x80 : 0));
    return octets;
  };

  it('are decoded exactly or refused', () => {
    expect(decodeOid(Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]))).toBe('1.2.840.10045.3.1.7');
    expect(decodeOid(Uint8Array.from([0x2a, ...arc(2n ** 53n - 1n)]))).toBe('1.2.9007199254740991');
    expect(() => decodeOid(Uint8Array.from([0x2a, ...arc(2n ** 53n + 1n)]))).toThrow(/bad OID/);
    expect(() => decodeOid(Uint8Array.from([0x2a, ...arc(2n ** 70n)]))).toThrow(/bad OID/);

    const integer = (...octets: number[]) => parseDer(Uint8Array.from([0x02, octets.length, ...octets]));
    expect(decodeSmallInteger(integer(0x7f, 0xff, 0xff, 0xff, 0xff, 0xff))).toBe(2 ** 47 - 1);
    expect(() => decodeSmallInteger(integer(0x20, 0, 0, 0, 0, 0, 1))).toThrow(/out of range/);
    expect(() => decodeSmallInteger(integer(0x80))).toThrow(/out of range/);
  });
});
