import { beforeAll, describe, expect, it } from 'vitest';
import {
  MemoryStore,
  createAppCheck,
  createProofMessage,
  proofBodyDigest,
  type AppCheck,
} from '../src/index';
import { utf8 } from '../src/util/bytes';
import {
  createFakeApple,
  createFakeKeystore,
  makeProof,
  type FakeIosDevice,
  type FakeKeystoreKey,
} from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const APP_ID = 'ABCDE12345.com.example.app';
const PACKAGE = 'com.example.app';
const DIGEST = new Uint8Array(32).fill(7);

let clock = Date.now();
let service: AppCheck;
let ios: { device: FakeIosDevice; token: string };
let otherIos: { device: FakeIosDevice; token: string };
let android: { key: FakeKeystoreKey; token: string };

beforeAll(async () => {
  const apple = await createFakeApple();
  const keystore = await createFakeKeystore();
  service = createAppCheck({
    secret: SECRET,
    store: new MemoryStore(),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    android: {
      packageName: PACKAGE,
      certificateSha256Digests: ['07'.repeat(32)],
      keyAttestation: { rootCertificates: [keystore.rootPem], revocationList: false },
    },
    now: () => clock,
  });

  const attestIos = async () => {
    const device = await apple.createDevice(APP_ID);
    const { challenge } = await service.createChallenge();
    const { token } = await service.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    return { device, token };
  };
  ios = await attestIos();
  otherIos = await attestIos();

  const { challenge } = await service.createChallenge();
  const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
  android = { key, token: (await service.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain })).token };
});

const request = { method: 'POST', path: '/api/orders?page=2', body: '{"item":42}' };
const target = { method: request.method, path: request.path };

describe('request proofs', () => {
  it('accept a request signed by the token\'s App Attest key', async () => {
    const token = await service.verifyToken(ios.token);
    const proof = await makeProof((message) => ios.device.assert(message), request);
    await expect(service.verifyProof(token, { proof, ...request, body: utf8(request.body) })).resolves.toBeUndefined();
  });

  it('accept a request signed by the token\'s Android Keystore key', async () => {
    const token = await service.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    await expect(service.verifyProof(token, { proof, ...request, body: utf8(request.body) })).resolves.toBeUndefined();
  });

  it('make a stolen token useless without the device key', async () => {
    // The thief has the victim's token and can sign with a key of their own.
    const stolen = await service.verifyToken(ios.token);
    const thiefProof = await makeProof((message) => otherIos.device.assert(message), request);
    await expect(service.verifyProof(stolen, { proof: thiefProof, ...target })).rejects.toMatchObject({
      code: 'proof_invalid',
      status: 401,
    });
    await expect(service.verifyProof(stolen, { proof: undefined, ...target })).rejects.toMatchObject({ code: 'proof_missing' });

    const stolenAndroid = await service.verifyToken(android.token);
    await expect(service.verifyProof(stolenAndroid, { proof: thiefProof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
  });

  it('bind the method, path, query and body', async () => {
    const token = await service.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    const body = utf8(request.body);
    const variants = [
      { ...request, method: 'PUT', body },
      { ...request, path: '/api/orders?page=3', body },
      { ...request, path: '/api/refunds?page=2', body },
      { ...request, body: utf8('{"item":43}') },
      { ...request, body: null },
    ];
    for (const variant of variants) {
      await expect(service.verifyProof(token, { proof, ...variant })).rejects.toMatchObject({ code: 'proof_invalid' });
    }
    // A caller that opts out of the body comparison still gets the signed digest checked for integrity.
    await expect(service.verifyProof(token, { proof, method: request.method, path: request.path })).resolves.toBeUndefined();
    const [timestamp, , signature] = proof.split('.');
    const swapped = `${timestamp}.${await proofBodyDigest(utf8('{"item":43}'))}.${signature}`;
    await expect(service.verifyProof(token, { proof: swapped, method: request.method, path: request.path })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
  });

  it('only reads the body after the signature checks out', async () => {
    const token = await service.verifyToken(android.token);
    let reads = 0;
    const body = async () => {
      reads++;
      return utf8(request.body);
    };
    await expect(service.verifyProof(token, { proof: `${Math.floor(clock / 1000)}.AAAA.AAAA`, ...request, body })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    expect(reads).toBe(0);
    await service.verifyProof(token, { proof: await makeProof(android.key.sign, request), ...request, body });
    expect(reads).toBe(1);
  });

  it('expire', async () => {
    const token = await service.verifyToken(android.token);
    const now = Math.floor(clock / 1000);
    const input = { method: 'GET', path: '/api/me' };
    for (const [offset, ok] of [[-299, true], [299, true], [-301, false], [301, false]] as const) {
      const proof = await makeProof(android.key.sign, { ...input, timestamp: now + offset });
      const result = service.verifyProof(token, { proof, ...input, body: null });
      if (ok) await expect(result).resolves.toBeUndefined();
      else await expect(result).rejects.toMatchObject({ code: 'proof_invalid', message: expect.stringContaining('window') });
    }
  });

  it('reject malformed proofs', async () => {
    const token = await service.verifyToken(android.token);
    for (const proof of ['garbage', 'a.b.c', `${Math.floor(clock / 1000)}.x.!!!`, `${'9'.repeat(40)}.a.b`, 'x'.repeat(5000)]) {
      await expect(service.verifyProof(token, { proof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
    }
  });

  it('use the documented message format', () => {
    expect(createProofMessage('post', '/api/x?y=1', 1700000000, 'digest')).toBe('app-check-proof:v1\nPOST\n/api/x?y=1\n1700000000\ndigest');
  });

  it('keep working after the token is refreshed', async () => {
    const { challenge } = await service.createChallenge();
    const refreshed = await service.assertIos({ keyId: ios.device.keyId, challenge, assertion: await ios.device.assert(challenge) });
    const token = await service.verifyToken(refreshed.token);
    // Per-request assertions advance the device counter; later refreshes must still be accepted.
    for (let i = 0; i < 3; i++) {
      const proof = await makeProof((message) => ios.device.assert(message), request);
      await service.verifyProof(token, { proof, ...request, body: utf8(request.body) });
    }
    const next = (await service.createChallenge()).challenge;
    await expect(service.assertIos({ keyId: ios.device.keyId, challenge: next, assertion: await ios.device.assert(next) })).resolves.toBeDefined();
  });
});

describe('proofs over HTTP', () => {
  const headers = (token: string, proof?: string): Record<string, string> => ({
    'x-app-check': token,
    'content-type': 'application/json',
    ...(proof ? { 'x-app-check-proof': proof } : {}),
  });

  it('verifyRequest() checks the proof and leaves the body readable', async () => {
    const proof = await makeProof(android.key.sign, request);
    const ok = new Request(`https://api.example.com${request.path}`, { method: 'POST', headers: headers(android.token, proof), body: request.body });
    await expect(service.verifyRequest(ok)).resolves.toMatchObject({ deviceId: expect.stringMatching(/^android:/) });
    expect(await ok.json()).toEqual({ item: 42 });

    const get = { method: 'GET', path: '/api/me' };
    const iosProof = await makeProof((message) => ios.device.assert(message), get);
    await expect(
      service.verifyRequest(new Request(`https://api.example.com${get.path}`, { headers: headers(ios.token, iosProof) })),
    ).resolves.toMatchObject({ platform: 'ios' });
  });

  it('verifyRequest() rejects missing, foreign and mismatched proofs', async () => {
    const url = `https://api.example.com${request.path}`;
    const proof = await makeProof(android.key.sign, request);
    const send = (token: string, body: string, withProof = true) =>
      service.verifyRequest(new Request(url, { method: 'POST', headers: headers(token, withProof ? proof : undefined), body }));

    await expect(send(android.token, request.body, false)).rejects.toMatchObject({ code: 'proof_missing', status: 401 });
    await expect(send(android.token, '{"item":43}')).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(send(ios.token, request.body)).rejects.toMatchObject({ code: 'proof_invalid' });
  });

  it('can skip the body comparison for streamed uploads', async () => {
    const upload = { method: 'POST', path: '/upload/blob', body: 'x'.repeat(10_000) };
    const proof = await makeProof(android.key.sign, upload);
    const sent = new Request(`https://api.example.com${upload.path}`, { method: 'POST', headers: headers(android.token, proof), body: 'y' });
    await expect(service.verifyRequest(sent, { verifyBody: false })).resolves.toMatchObject({ platform: 'android' });
    await expect(service.verifyRequest(sent.clone())).rejects.toMatchObject({ code: 'proof_invalid' });
  });

  it('cap the body read for the digest comparison', async () => {
    const big = { ...request, body: JSON.stringify({ item: 'x'.repeat(200) }) };
    const proof = await makeProof(android.key.sign, big);
    const url = `https://api.example.com${big.path}`;
    const chunked = new Request(url, {
      method: 'POST',
      headers: headers(android.token, proof),
      // A stream has no Content-Length: the limit is enforced while reading.
      body: new Blob([big.body]).stream(),
      duplex: 'half',
    } as RequestInit);
    await expect(service.verifyRequest(chunked, { maxBodyBytes: 100 })).rejects.toMatchObject({ code: 'payload_too_large', status: 413 });

    // A replayed proof with a huge streamed body: not read much past the limit.
    let pulled = 0;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 64 * 1024;
        controller.enqueue(new Uint8Array(64 * 1024));
        if (pulled >= 64 * 1024 * 1024) controller.close();
      },
    });
    const init = { method: 'POST', headers: headers(android.token, proof), body: endless, duplex: 'half' } as RequestInit;
    await expect(service.verifyRequest(new Request(url, init), { maxBodyBytes: 1024 * 1024 })).rejects.toMatchObject({
      code: 'payload_too_large',
    });
    expect(pulled).toBeLessThan(8 * 1024 * 1024);
    await expect(service.verifyRequest(new Request(url), { maxBodyBytes: 1.5 })).rejects.toMatchObject({ code: 'misconfigured' });
    const consumed = new Request(url, { method: 'POST', headers: headers(android.token, proof), body: big.body });
    await consumed.text();
    await expect(service.verifyRequest(consumed, { maxBodyBytes: 1000 })).rejects.toMatchObject({
      code: 'misconfigured',
      message: expect.stringContaining('before reading the body'),
    });
    const fits = new Request(url, { method: 'POST', headers: headers(android.token, proof), body: big.body });
    await expect(service.verifyRequest(fits, { maxBodyBytes: 1000 })).resolves.toMatchObject({ platform: 'android' });
  });

  it('verifyRequest() does the same for plain Request objects', async () => {
    const url = `https://api.example.com${request.path}`;
    const proof = await makeProof(android.key.sign, request);
    const build = (body: string, withProof = true) =>
      new Request(url, { method: 'POST', headers: headers(android.token, withProof ? proof : undefined), body });

    const good = build(request.body);
    await expect(service.verifyRequest(good, { requireProof: true })).resolves.toMatchObject({ platform: 'android' });
    expect(await good.json()).toEqual({ item: 42 }); // still readable

    await expect(service.verifyRequest(build('{"item":43}'), { requireProof: true })).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(service.verifyRequest(build(request.body, false), { requireProof: true })).rejects.toMatchObject({ code: 'proof_missing' });
    await expect(service.verifyRequest(build(request.body, false))).rejects.toMatchObject({ code: 'proof_missing' });
    await expect(service.verifyRequest(build(request.body))).resolves.toMatchObject({ platform: 'android' });
    await expect(service.verifyRequest(build(request.body, false), { requireProof: false })).resolves.toBeDefined();
    await expect(service.verifyRequest(new Request(url))).rejects.toMatchObject({ code: 'token_missing' });
  });
});
