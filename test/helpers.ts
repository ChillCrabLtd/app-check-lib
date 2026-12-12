// Test fakes built with fresh keys on each run: Apple's App Attest PKI and devices, an
// Android Keystore under Google-shaped attestation chains, Play Integrity tokens, and
// request proofs. Real Apple and Google data is in test/fixtures.

import 'reflect-metadata';
import * as x509 from '@peculiar/x509';
import type { webcrypto } from 'node:crypto';
import { base64Encode, base64UrlEncode, concatBytes, utf8 } from '../src/util/bytes';
import { sha256 } from '../src/util/crypto';

x509.cryptoProvider.set(crypto);

// ------------------------------------------------------------------ encoders

function cborHead(major: number, value: number): Uint8Array {
  if (value < 24) return Uint8Array.of((major << 5) | value);
  if (value < 0x100) return Uint8Array.of((major << 5) | 24, value);
  if (value < 0x10000) return Uint8Array.of((major << 5) | 25, value >> 8, value & 0xff);
  return Uint8Array.of((major << 5) | 26, value >>> 24, (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff);
}

/** Minimal CBOR encoder: integers, strings, byte strings, arrays, and plain objects as maps. */
export function cborEncode(value: unknown): Uint8Array {
  if (typeof value === 'number') return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  if (typeof value === 'string') return concatBytes(cborHead(3, utf8(value).length), utf8(value));
  if (value instanceof Uint8Array) return concatBytes(cborHead(2, value.length), value);
  if (Array.isArray(value)) return concatBytes(cborHead(4, value.length), ...value.map(cborEncode));
  if (value && typeof value === 'object') {
    const entries = Object.entries(value);
    return concatBytes(cborHead(5, entries.length), ...entries.flatMap(([k, v]) => [cborEncode(k), cborEncode(v)]));
  }
  throw new Error('unsupported CBOR value');
}

function derInteger(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let body = bytes.subarray(start);
  if (body[0] & 0x80) body = concatBytes(Uint8Array.of(0), body);
  return concatBytes(Uint8Array.of(0x02, body.length), body);
}

/** r||s to the ASN.1 form Apple and Android emit. */
export function ecdsaRawToDer(raw: Uint8Array): Uint8Array {
  const half = raw.length / 2;
  const body = concatBytes(derInteger(raw.subarray(0, half)), derInteger(raw.subarray(half)));
  return concatBytes(Uint8Array.of(0x30, body.length), body);
}

async function signP256(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, data as Uint8Array<ArrayBuffer>));
}

function generateEcKey(namedCurve: 'P-256' | 'P-384'): Promise<webcrypto.CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve }, true, ['sign', 'verify']);
}

// ------------------------------------------------------------- fake Apple PKI

/** A stand-in for Apple's App Attest CA: a root and an intermediate that certify device keys. */
export interface FakeApple {
  /** Pass as `ios.rootCertificate`. */
  rootPem: string;
  /** Simulates `generateKey` + `attestKey` on a device. */
  createDevice(appId: string, options?: DeviceOptions): Promise<FakeIosDevice>;
}

export interface DeviceOptions {
  /** Which AAGUID the attestation carries. Default production. */
  environment?: 'production' | 'development' | 'sandbox';
  /** Appended to authData as Apple's extensions map. */
  validationCategory?: number;
  /** Override when the leaf certificate becomes valid, to test expiry. */
  certificateNotBefore?: Date;
  /** Mark the leaf certificate as a CA, which Apple never does. */
  credentialIsCa?: boolean;
}

export interface FakeIosDevice {
  /** Base64, as DCAppAttestService returns it. */
  keyId: string;
  /** An attestation object for `challenge`, base64. */
  attest(challenge: string): Promise<string>;
  /** An assertion over `challenge`, base64. `counter` and `appId` override what it carries. */
  assert(challenge: string, options?: { counter?: number; appId?: string }): Promise<string>;
}

/** A new fake App Attest CA (P-384, like Apple's). */
export async function createFakeApple(): Promise<FakeApple> {
  const notBefore = new Date(Date.now() - 86_400_000);
  const notAfter = new Date(Date.now() + 365 * 86_400_000);
  const rootKeys = await generateEcKey('P-384');
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: 'CN=Fake App Attestation Root CA',
    notBefore,
    notAfter,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    keys: rootKeys,
    extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
  });
  const intermediateKeys = await generateEcKey('P-384');
  const intermediate = await x509.X509CertificateGenerator.create({
    serialNumber: '02',
    subject: 'CN=Fake App Attestation CA 1',
    issuer: root.subject,
    notBefore,
    notAfter,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    publicKey: intermediateKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(true, 0, true)],
  });

  return {
    rootPem: root.toString('pem'),
    async createDevice(appId, options = {}) {
      const deviceKeys = await generateEcKey('P-256');
      const point = new Uint8Array(await crypto.subtle.exportKey('raw', deviceKeys.publicKey));
      const keyIdBytes = await sha256(point);
      const rpIdHash = await sha256(utf8(appId));
      let counter = 0;

      return {
        keyId: base64Encode(keyIdBytes),

        async attest(challenge) {
          const aaguid =
            options.environment === 'development'
              ? utf8('appattestdevelop')
              : options.environment === 'sandbox'
                ? utf8('appattestsandbox')
                : concatBytes(utf8('appattest'), new Uint8Array(7));
          const coseKey = cborEncode({ kty: 2 }); // stand-in; the verifier reads the key from the certificate
          const extensions =
            options.validationCategory === undefined
              ? new Uint8Array(0)
              : cborEncode({
                  apple_bundle_version_01: '1.0',
                  apple_validation_category_01: Uint8Array.of(options.validationCategory, 0, 0, 0),
                });
          const authData = concatBytes(
            rpIdHash,
            Uint8Array.of(0x40),
            new Uint8Array(4), // counter 0
            aaguid,
            Uint8Array.of(0, keyIdBytes.length),
            keyIdBytes,
            coseKey,
            extensions,
          );
          const nonce = await sha256(concatBytes(authData, await sha256(utf8(challenge))));
          // SEQUENCE { [1] { OCTET STRING nonce } }
          const nonceExtension = concatBytes(Uint8Array.of(0x30, 0x24, 0xa1, 0x22, 0x04, 0x20), nonce);
          const leafNotBefore = options.certificateNotBefore ?? new Date(Date.now() - 60_000);
          const leaf = await x509.X509CertificateGenerator.create({
            serialNumber: '03',
            subject: 'CN=fake-credential',
            issuer: intermediate.subject,
            notBefore: leafNotBefore,
            notAfter: new Date(leafNotBefore.getTime() + 3 * 86_400_000),
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            publicKey: deviceKeys.publicKey,
            signingKey: intermediateKeys.privateKey,
            extensions: [
              new x509.BasicConstraintsExtension(options.credentialIsCa ?? false, undefined, true),
              new x509.Extension('1.2.840.113635.100.8.2', false, nonceExtension as Uint8Array<ArrayBuffer>),
            ],
          });
          return base64Encode(
            cborEncode({
              fmt: 'apple-appattest',
              attStmt: {
                x5c: [new Uint8Array(leaf.rawData), new Uint8Array(intermediate.rawData)],
                receipt: utf8('fake-receipt'),
              },
              authData,
            }),
          );
        },

        async assert(challenge, assertOptions = {}) {
          counter = assertOptions.counter ?? counter + 1;
          const hash = assertOptions.appId ? await sha256(utf8(assertOptions.appId)) : rpIdHash;
          const authenticatorData = concatBytes(
            hash,
            Uint8Array.of(0x00),
            Uint8Array.of(counter >>> 24, (counter >> 16) & 0xff, (counter >> 8) & 0xff, counter & 0xff),
          );
          const nonce = await sha256(concatBytes(authenticatorData, await sha256(utf8(challenge))));
          const signature = ecdsaRawToDer(await signP256(deviceKeys.privateKey, nonce));
          return base64Encode(cborEncode({ signature, authenticatorData }));
        },
      };
    },
  };
}

/**
 * A root > intermediate > leaf chain for X.509 path validation tests, DER, leaf first.
 * Optionally the intermediate carries a KeyUsage without keyCertSign, or the leaf an
 * extension marked critical that no verifier understands.
 */
export async function createTestChain(
  options: { intermediateKeyUsage?: x509.KeyUsageFlags; leafCriticalExtension?: string } = {},
): Promise<{ root: Uint8Array; chain: Uint8Array[] }> {
  const notBefore = new Date(Date.now() - 86_400_000);
  const notAfter = new Date(Date.now() + 86_400_000);
  const rootKeys = await generateEcKey('P-256');
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: 'CN=Test Root',
    notBefore,
    notAfter,
    keys: rootKeys,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
    extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
  });
  const intermediateKeys = await generateEcKey('P-256');
  const intermediate = await x509.X509CertificateGenerator.create({
    serialNumber: '02',
    subject: 'CN=Test Intermediate',
    issuer: root.subject,
    notBefore,
    notAfter,
    publicKey: intermediateKeys.publicKey,
    signingKey: rootKeys.privateKey,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      ...(options.intermediateKeyUsage === undefined ? [] : [new x509.KeyUsagesExtension(options.intermediateKeyUsage, true)]),
    ],
  });
  const leafKeys = await generateEcKey('P-256');
  const leaf = await x509.X509CertificateGenerator.create({
    serialNumber: '03',
    subject: 'CN=Test Leaf',
    issuer: intermediate.subject,
    notBefore,
    notAfter,
    publicKey: leafKeys.publicKey,
    signingKey: intermediateKeys.privateKey,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
    extensions: options.leafCriticalExtension
      ? [new x509.Extension(options.leafCriticalExtension, true, Uint8Array.of(0x05, 0x00) as Uint8Array<ArrayBuffer>)]
      : [],
  });
  return {
    root: new Uint8Array(root.rawData),
    chain: [new Uint8Array(leaf.rawData), new Uint8Array(intermediate.rawData)],
  };
}

// --------------------------------------------------------- fake Android Keystore

function derLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  if (length < 0x100) return Uint8Array.of(0x81, length);
  return Uint8Array.of(0x82, length >> 8, length & 0xff);
}

function derTlv(tag: number | Uint8Array, ...content: Uint8Array[]): Uint8Array {
  const body = concatBytes(...content);
  return concatBytes(typeof tag === 'number' ? Uint8Array.of(tag) : tag, derLength(body.length), body);
}

function derSmallInt(tag: number, value: number): Uint8Array {
  const bytes: number[] = [];
  do {
    bytes.unshift(value & 0xff);
    value = Math.floor(value / 256);
  } while (value > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return derTlv(tag, Uint8Array.from(bytes));
}

/** `[n] EXPLICIT`, using the high-tag-number form Android's authorization lists need. */
function derExplicit(tagNumber: number, content: Uint8Array): Uint8Array {
  if (tagNumber < 31) return derTlv(0xa0 | tagNumber, content);
  const digits: number[] = [];
  for (let n = tagNumber; n > 0; n = Math.floor(n / 128)) digits.unshift(n & 0x7f);
  return derTlv(Uint8Array.from([0xbf, ...digits.map((d, i) => (i < digits.length - 1 ? d | 0x80 : d))]), content);
}

export interface FakeKeyOptions {
  challenge: string;
  packageName?: string;
  /** SHA-256 digest of the app signing certificate. */
  signatureDigest?: Uint8Array;
  /** SecurityLevel ENUMERATED: 0 software, 1 TEE (default), 2 StrongBox. */
  securityLevel?: 0 | 1 | 2;
  /** Defaults to `securityLevel`. */
  keyMintSecurityLevel?: 0 | 1 | 2;
  /** VerifiedBootState ENUMERATED: 0 verified (default), 1 self-signed, 2 unverified, 3 failed. */
  bootState?: 0 | 1 | 2 | 3;
  deviceLocked?: boolean;
  /** KeyOrigin; default 0, GENERATED. */
  origin?: number;
  /** YYYYMM; default 202602. */
  patchLevel?: number;
}

/** A KeyDescription (attestation version 400) with the given values, DER, as the attestation extension holds it. */
export function encodeKeyDescription(options: FakeKeyOptions): Uint8Array {
  const level = options.securityLevel ?? 1;
  const applicationId = derTlv(
    0x30,
    derTlv(0x31, derTlv(0x30, derTlv(0x04, utf8(options.packageName ?? 'com.example.app')), derSmallInt(0x02, 42))),
    derTlv(0x31, derTlv(0x04, options.signatureDigest ?? new Uint8Array(32).fill(7))),
  );
  const rootOfTrust = derTlv(
    0x30,
    derTlv(0x04, new Uint8Array(32).fill(1)),
    derTlv(0x01, Uint8Array.of(options.deviceLocked === false ? 0x00 : 0xff)),
    derSmallInt(0x0a, options.bootState ?? 0),
    derTlv(0x04, new Uint8Array(32).fill(2)),
  );
  return derTlv(
    0x30,
    derSmallInt(0x02, 400),
    derSmallInt(0x0a, level),
    derSmallInt(0x02, 400),
    derSmallInt(0x0a, options.keyMintSecurityLevel ?? level),
    derTlv(0x04, utf8(options.challenge)),
    derTlv(0x04),
    derTlv(0x30, derExplicit(701, derSmallInt(0x02, 1_771_894_563)), derExplicit(709, derTlv(0x04, applicationId))),
    derTlv(
      0x30,
      derExplicit(1, derTlv(0x31, derSmallInt(0x02, 2))),
      derExplicit(702, derSmallInt(0x02, options.origin ?? 0)),
      derExplicit(704, rootOfTrust),
      derExplicit(705, derSmallInt(0x02, 160000)),
      derExplicit(706, derSmallInt(0x02, options.patchLevel ?? 202602)),
    ),
  );
}

export interface FakeKeystoreKey {
  /** The attested key's SubjectPublicKeyInfo, and the same in base64 (`publicKey.encoded`). */
  spki: Uint8Array;
  publicKey: string;
  /** What `KeyStore.getCertificateChain()` returns: leaf first, base64 DER, root last. */
  chain: string[];
  /** Hex serial numbers of the non-root certificates. */
  serials: string[];
  /** SHA256withECDSA over the message, DER, base64. */
  sign(message: string): Promise<string>;
  /** An attacker using this attested key as a CA for a certificate with made-up contents. */
  forgeChild(options: FakeKeyOptions): Promise<string[]>;
}

/** A device's Keystore under a fake Google attestation root. */
export interface FakeKeystore {
  /** Pass in `rootCertificates`. */
  rootPem: string;
  /** A new attested key whose attestation extension carries `options`. */
  createKey(options: FakeKeyOptions): Promise<FakeKeystoreKey>;
}

/** The Android key attestation extension (see src/android/key-attestation.ts). */
const KEY_DESCRIPTION_OID = '1.3.6.1.4.1.11129.2.1.17';

/**
 * A fake Keystore whose chains have the shape of real ones: factory (root, intermediate
 * named by serialNumber, attestation key) or RKP (root, Droid CA2, Droid CA3, attestation key).
 */
export async function createFakeKeystore(
  options: {
    provisioning?: 'remote' | 'factory';
    attestationCertificateExpired?: boolean;
    /** Security level the attestation certificate names (RKP: its O attribute). Default TEE. */
    chainSecurityLevel?: 'TEE' | 'StrongBox';
  } = {},
): Promise<FakeKeystore> {
  const longAgo = new Date(Date.now() - 400 * 86_400_000);
  const yesterday = new Date(Date.now() - 86_400_000);
  const nextYear = new Date(Date.now() + 365 * 86_400_000);
  const ca = [new x509.BasicConstraintsExtension(true, undefined, true)];

  const rootKeys = await generateEcKey('P-384');
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '0a01',
    name: 'CN=Fake Key Attestation CA1',
    notBefore: longAgo,
    notAfter: nextYear,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    keys: rootKeys,
    extensions: ca,
  });
  const intermediateKeys = await generateEcKey('P-384');
  const intermediate = await x509.X509CertificateGenerator.create({
    serialNumber: '0a02',
    // Google's verifier tells factory keys from RKP ones by a serialNumber attribute here.
    subject: options.provisioning === 'factory' ? '2.5.4.5=e18c4f2ca699739a' : 'CN=Droid CA2, O=Google LLC',
    issuer: root.subject,
    notBefore: longAgo,
    notAfter: nextYear,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    publicKey: intermediateKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: ca,
  });
  // Real RKP chains carry one more Google CA between Droid CA2 and the device:
  // leaf → device attestation key → Droid CA3 → Droid CA2 → root. Factory chains do not.
  const googleCas = [intermediate];
  let issuerKeys = intermediateKeys;
  if (options.provisioning !== 'factory') {
    const ca3Keys = await generateEcKey('P-384');
    const ca3 = await x509.X509CertificateGenerator.create({
      serialNumber: '0a04',
      subject: 'CN=Droid CA3, O=Google LLC',
      issuer: intermediate.subject,
      notBefore: longAgo,
      notAfter: nextYear,
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
      publicKey: ca3Keys.publicKey,
      signingKey: intermediateKeys.privateKey,
      extensions: ca,
    });
    googleCas.unshift(ca3);
    issuerKeys = ca3Keys;
  }
  const attestationKeys = await generateEcKey('P-256');
  const attestation = await x509.X509CertificateGenerator.create({
    serialNumber: '0a03',
    subject:
      options.provisioning === 'factory'
        ? `CN=Android Keystore Attestation${options.chainSecurityLevel === 'StrongBox' ? ' StrongBox' : ''}`
        : `CN=f165849ef08b4658dd0a8ab95be53006, O=${options.chainSecurityLevel ?? 'TEE'}`,
    issuer: googleCas[0].subject,
    notBefore: longAgo,
    notAfter: options.attestationCertificateExpired ? yesterday : nextYear,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    publicKey: attestationKeys.publicKey,
    signingKey: issuerKeys.privateKey,
    extensions: ca,
  });
  const upper = [attestation, ...googleCas, root].map((certificate) => base64Encode(new Uint8Array(certificate.rawData)));

  let serial = 0x1000;
  return {
    rootPem: root.toString('pem'),
    async createKey(keyOptions) {
      const keys = await generateEcKey('P-256');
      const leafSerial = (serial++).toString(16);
      const leaf = await x509.X509CertificateGenerator.create({
        serialNumber: leafSerial,
        subject: 'CN=Android Keystore Key',
        issuer: attestation.subject,
        // Keystore leaf certificates carry arbitrary validity; it must not matter.
        notBefore: new Date('1970-01-01T00:00:00Z'),
        notAfter: new Date('1970-01-02T00:00:00Z'),
        signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
        publicKey: keys.publicKey,
        signingKey: attestationKeys.privateKey,
        extensions: [new x509.Extension(KEY_DESCRIPTION_OID, false, encodeKeyDescription(keyOptions) as Uint8Array<ArrayBuffer>)],
      });
      const chain = [base64Encode(new Uint8Array(leaf.rawData)), ...upper];
      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey));
      return {
        spki,
        publicKey: base64Encode(spki),
        chain,
        serials: [leafSerial, '0a03', ...googleCas.map((certificate) => certificate.serialNumber)],
        sign: async (message) => base64Encode(ecdsaRawToDer(await signP256(keys.privateKey, utf8(message)))),
        async forgeChild(forgedOptions) {
          const attackerKeys = await generateEcKey('P-256');
          const forged = await x509.X509CertificateGenerator.create({
            serialNumber: '0bad',
            subject: 'CN=Android Keystore Key',
            issuer: leaf.subject,
            notBefore: yesterday,
            notAfter: nextYear,
            signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
            publicKey: attackerKeys.publicKey,
            signingKey: keys.privateKey,
            extensions: [new x509.Extension(KEY_DESCRIPTION_OID, false, encodeKeyDescription(forgedOptions) as Uint8Array<ArrayBuffer>)],
          });
          return [base64Encode(new Uint8Array(forged.rawData)), ...chain];
        },
      };
    },
  };
}

/** The host test requests go to, unless they name another. */
export const PROOF_HOST = 'api.example.com';

/** Builds the `X-App-Check-Proof` header the way a client would. */
export async function makeProof(
  sign: (message: string) => Promise<string>,
  request: {
    method: string;
    path: string;
    body?: string;
    timestamp?: number;
    host?: string;
    nonce?: string;
    /** The Authorization header the request is sent with. */
    authorization?: string | null;
  },
): Promise<string> {
  const timestamp = request.timestamp ?? Math.floor(Date.now() / 1000);
  const nonce = request.nonce ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const digest = base64UrlEncode(await sha256(utf8(request.body ?? '')));
  const credentials = base64UrlEncode(await sha256(utf8(request.authorization ?? '')));
  const host = request.host ?? PROOF_HOST;
  const message = `app-check-proof:v1\n${host}\n${request.method.toUpperCase()}\n${request.path}\n${timestamp}\n${nonce}\n${digest}\n${credentials}`;
  return `${timestamp}.${nonce}.${digest}.${await sign(message)}`;
}

// ------------------------------------------------------- fake Play Integrity

/** Issues classic Play Integrity tokens under fresh response keys. */
export interface FakePlayIntegrity {
  /** What Play Console hands out under "Manage and download my response encryption keys". */
  responseKeys: { decryptionKey: string; verificationKey: string };
  /** A classic integrity token (JWE around an ES256 JWS) carrying `payload`, as the Play Integrity API issues it. */
  token(payload: unknown): Promise<string>;
}

export async function createFakePlayIntegrity(): Promise<FakePlayIntegrity> {
  const aes = randomKey(32);
  const signing = await generateEcKey('P-256');
  const verificationKey = base64Encode(new Uint8Array(await crypto.subtle.exportKey('spki', signing.publicKey)));
  const kek = await crypto.subtle.importKey('raw', aes as Uint8Array<ArrayBuffer>, 'AES-KW', false, ['wrapKey']);
  return {
    responseKeys: { decryptionKey: base64Encode(aes), verificationKey },
    async token(payload) {
      const jwsHeader = base64UrlEncode(utf8(JSON.stringify({ alg: 'ES256' })));
      const jwsPayload = base64UrlEncode(utf8(JSON.stringify(payload)));
      const signature = await signP256(signing.privateKey, utf8(`${jwsHeader}.${jwsPayload}`));
      const jws = `${jwsHeader}.${jwsPayload}.${base64UrlEncode(signature)}`;

      const header = base64UrlEncode(utf8(JSON.stringify({ alg: 'A256KW', enc: 'A256GCM' })));
      const cek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
      const encryptedKey = new Uint8Array(await crypto.subtle.wrapKey('raw', cek, kek, 'AES-KW'));
      const iv = randomKey(12);
      const sealed = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer>, additionalData: utf8(header) as Uint8Array<ArrayBuffer>, tagLength: 128 },
          cek,
          utf8(jws) as Uint8Array<ArrayBuffer>,
        ),
      );
      const ciphertext = sealed.subarray(0, sealed.length - 16);
      const tag = sealed.subarray(sealed.length - 16);
      return [header, encryptedKey, iv, ciphertext, tag].map((part) => (typeof part === 'string' ? part : base64UrlEncode(part))).join('.');
    },
  };
}

function randomKey(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** A plain (unattested) Keystore key, as the Play Integrity flow uses it. */
export interface FakeDeviceKey {
  /** `publicKey.encoded`: SubjectPublicKeyInfo DER. */
  spki: Uint8Array;
  /** Base64 of `spki`, as the client sends it. */
  publicKey: string;
  /** SHA256withECDSA over the message, DER, base64. */
  sign(message: string): Promise<string>;
}

/** A new P-256 device key. */
export async function createDeviceKey(): Promise<FakeDeviceKey> {
  const keys = await generateEcKey('P-256');
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey));
  return {
    spki,
    publicKey: base64Encode(spki),
    sign: async (message) => base64Encode(ecdsaRawToDer(await signP256(keys.privateKey, utf8(message)))),
  };
}
