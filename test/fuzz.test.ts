import { beforeAll, describe, expect, it } from 'vitest';
import { MemoryStore, createAppCheck, playIntegrityRequestHash, type AppCheck } from '../src/index';
import { base64Decode, base64Encode, base64UrlEncode, equalBytes } from '../src/util/bytes';
import { decodeCbor, type CborValue } from '../src/util/cbor';
import { derChildren, parseDer } from '../src/util/der';
import { parseCertificate } from '../src/util/x509';
import { createFakeApple, createFakeKeystore, createFakePlayIntegrity, type FakeIosDevice, type FakeKeystoreKey } from './helpers';

const APP_ID = 'ABCDE12345.com.example.app';
const ROUNDS = 1500;

/** Deterministic, so a failure can be reproduced. */
function generator(seed: number): () => number {
  return () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
}

/** One small corruption: a flipped bit, a replaced byte, a truncation or a run of 0xff. */
function corrupt(bytes: Uint8Array, random: () => number): Uint8Array {
  const out = bytes.slice();
  const at = Math.floor(random() * out.length);
  switch (Math.floor(random() * 4)) {
    case 0:
      out[at] ^= 1 << Math.floor(random() * 8);
      return out;
    case 1:
      out[at] = Math.floor(random() * 256);
      return out;
    case 2:
      return out.subarray(0, at);
    default:
      out.fill(0xff, at, at + 4);
      return out;
  }
}

/** The parts of an App Attest attestation object that verification vouches for. */
function authenticatedParts(attestation: Uint8Array): Uint8Array[] {
  const object = decodeCbor(attestation) as Map<string, CborValue>;
  const statement = object.get('attStmt') as Map<string, CborValue>;
  return [object.get('authData') as Uint8Array, ...(statement.get('x5c') as Uint8Array[])];
}

let service: AppCheck;
let challenge: string;
let fresh: { device: FakeIosDevice; attestation: Uint8Array };
let registered: FakeIosDevice;
let attestedKey: FakeKeystoreKey;
let registeredKey: { keyId: string; signature: Uint8Array };
/** A server on the other Android flow: Play Integrity with `hardwareKey`, and an input it accepts. */
let integrity: { service: AppCheck; input: { challenge: string; integrityToken: string; publicKey: string; signature: string; certificateChain: string[] } };

beforeAll(async () => {
  const apple = await createFakeApple();
  const keystore = await createFakeKeystore();
  service = createAppCheck({
    secret: 'test-secret-test-secret-test-secret-0123',
    store: new MemoryStore(),
    // Every round reuses one challenge.
    oneTimeChallenges: false,
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    android: {
      packageName: 'com.example.app',
      certificateSha256Digests: ['07'.repeat(32)],
      keyAttestation: { rootCertificates: [keystore.rootPem], revocationList: false },
    },
  });
  ({ challenge } = await service.createChallenge());

  const device = await apple.createDevice(APP_ID);
  fresh = { device, attestation: base64Decode(await device.attest(challenge)) };
  registered = await apple.createDevice(APP_ID);
  await service.attestIos({ keyId: registered.keyId, challenge, attestation: await registered.attest(challenge) });

  const digest = new Uint8Array(32).fill(7);
  attestedKey = await keystore.createKey({ challenge, signatureDigest: digest });
  const key = await keystore.createKey({ challenge, signatureDigest: digest });
  const { keyId } = await service.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
  registeredKey = { keyId: keyId!, signature: base64Decode(await key.sign(challenge)) };

  const play = await createFakePlayIntegrity();
  const integrityService = createAppCheck({
    secret: 'test-secret-test-secret-test-secret-0123',
    store: new MemoryStore(),
    oneTimeChallenges: false,
    android: {
      packageName: 'com.example.app',
      certificateSha256Digests: ['07'.repeat(32)],
      playIntegrity: { responseKeys: play.responseKeys, hardwareKey: { rootCertificates: [keystore.rootPem], revocationList: false } },
    },
  });
  const integrityChallenge = (await integrityService.createChallenge()).challenge;
  const deviceKey = await keystore.createKey({ challenge: integrityChallenge, signatureDigest: digest });
  const integrityToken = await play.token({
    requestDetails: {
      requestPackageName: 'com.example.app',
      nonce: await playIntegrityRequestHash(integrityChallenge, deviceKey.spki),
      timestampMillis: String(Date.now() - 1000),
    },
    appIntegrity: {
      appRecognitionVerdict: 'PLAY_RECOGNIZED',
      packageName: 'com.example.app',
      certificateSha256Digest: [base64UrlEncode(digest)],
      versionCode: '1',
    },
    deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
  });
  integrity = {
    service: integrityService,
    input: {
      challenge: integrityChallenge,
      integrityToken,
      publicKey: deviceKey.publicKey,
      signature: await deviceKey.sign(integrityChallenge),
      certificateChain: deviceKey.chain,
    },
  };
  expect(await integrityService.handle('android/play-integrity', integrity.input)).toMatchObject({ status: 200 });
});

// Whatever a client sends, the answer is a clean rejection: never a server error,
// and never a token unless every byte that verification vouches for is intact.
describe('corrupted input', () => {
  it('is rejected by ios/attest unless only unauthenticated bytes changed', async () => {
    const random = generator(1);
    const original = authenticatedParts(fresh.attestation);
    for (let round = 0; round < ROUNDS; round++) {
      const corrupted = corrupt(fresh.attestation, random);
      const result = await service.handle('ios/attest', {
        keyId: fresh.device.keyId,
        challenge,
        attestation: base64Encode(corrupted),
      });
      expect([400, 403, 200]).toContain(result.status);
      if (result.status === 200) {
        // Only the receipt may differ: Apple's signature does not cover it (see `ios.checkAttestation`).
        const parts = authenticatedParts(corrupted);
        expect(parts.length).toBe(original.length);
        parts.forEach((part, index) => expect(equalBytes(part, original[index])).toBe(true));
      }
    }
  });

  it('is rejected by android/key-attestation unless only the discarded root copy changed', async () => {
    const random = generator(2);
    const chain = attestedKey.chain.map(base64Decode);
    for (let round = 0; round < ROUNDS; round++) {
      const index = Math.floor(random() * chain.length);
      const corrupted = corrupt(chain[index], random);
      const result = await service.handle('android/key-attestation', {
        challenge,
        signature: await attestedKey.sign(challenge),
        certificateChain: chain.map((certificate, i) => base64Encode(i === index ? corrupted : certificate)),
      });
      expect([400, 403, 200]).toContain(result.status);
      if (result.status === 200) {
        // The device's own copy of the root carries no trust and is replaced by ours.
        expect(index === chain.length - 1 || equalBytes(corrupted, chain[index])).toBe(true);
      }
    }
  });

  it('is rejected by android/key-attestation when the proof of possession is corrupted', async () => {
    const random = generator(5);
    const signature = base64Decode(await attestedKey.sign(challenge));
    for (let round = 0; round < ROUNDS; round++) {
      const corrupted = corrupt(signature, random);
      const result = await service.handle('android/key-attestation', {
        challenge,
        signature: base64Encode(corrupted),
        certificateChain: attestedKey.chain,
      });
      expect([400, 403, 200]).toContain(result.status);
      if (result.status === 200) expect(equalBytes(corrupted, signature)).toBe(true);
    }
  });

  it('is rejected by android/play-integrity with hardwareKey unless only the discarded root copy changed', async () => {
    const random = generator(6);
    const { service: integrityService, input } = integrity;
    const chain = input.certificateChain.map(base64Decode);
    const signature = base64Decode(input.signature);
    for (let round = 0; round < ROUNDS; round++) {
      // Each round corrupts one certificate of the chain, or the signature.
      const index = Math.floor(random() * (chain.length + 1));
      if (index === chain.length) {
        const corrupted = corrupt(signature, random);
        const result = await integrityService.handle('android/play-integrity', { ...input, signature: base64Encode(corrupted) });
        expect([400, 403, 200]).toContain(result.status);
        if (result.status === 200) expect(equalBytes(corrupted, signature)).toBe(true);
        continue;
      }
      const corrupted = corrupt(chain[index], random);
      const result = await integrityService.handle('android/play-integrity', {
        ...input,
        certificateChain: chain.map((certificate, i) => base64Encode(i === index ? corrupted : certificate)),
      });
      expect([400, 403, 200]).toContain(result.status);
      if (result.status === 200) expect(index === chain.length - 1 || equalBytes(corrupted, chain[index])).toBe(true);
    }
  });

  it('answers wrongly typed fields of android/play-integrity with 400', async () => {
    const { service: integrityService, input } = integrity;
    const values = [undefined, null, 5, true, '', 'not base64!', {}, [], [1, 2], ['', ''], ['AAAA'], Array(9).fill(input.certificateChain[0])];
    for (const value of values) {
      for (const field of ['certificateChain', 'signature', 'publicKey'] as const) {
        const result = await integrityService.handle('android/play-integrity', { ...input, [field]: value });
        expect([400, 403]).toContain(result.status);
      }
    }
  });

  it('is rejected by ios/assert and android/assert', async () => {
    const random = generator(3);
    for (let round = 0; round < ROUNDS; round++) {
      const assertion = base64Decode(await registered.assert(challenge));
      const corruptedAssertion = corrupt(assertion, random);
      const ios = await service.handle('ios/assert', {
        keyId: registered.keyId,
        challenge,
        assertion: base64Encode(corruptedAssertion),
      });
      expect([400, 403, 200]).toContain(ios.status);
      if (ios.status === 200) expect(equalBytes(corruptedAssertion, assertion)).toBe(true);

      const corruptedSignature = corrupt(registeredKey.signature, random);
      const android = await service.handle('android/assert', {
        keyId: registeredKey.keyId,
        challenge,
        signature: base64Encode(corruptedSignature),
      });
      expect([400, 403, 200]).toContain(android.status);
      if (android.status === 200) expect(equalBytes(corruptedSignature, registeredKey.signature)).toBe(true);
    }
  });

  it('makes the parsers throw plain errors', () => {
    const random = generator(4);
    const inputs = [fresh.attestation, ...attestedKey.chain.map(base64Decode)];
    const parsers = [decodeCbor, parseCertificate, (bytes: Uint8Array) => derChildren(parseDer(bytes).value)];
    for (let round = 0; round < ROUNDS; round++) {
      const corrupted = corrupt(inputs[round % inputs.length], random);
      for (const parse of parsers) {
        try {
          parse(corrupted);
        } catch (error) {
          expect(error).toBeInstanceOf(Error);
        }
      }
    }
  });
});
