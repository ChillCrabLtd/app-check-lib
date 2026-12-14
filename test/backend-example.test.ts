import { connect, type AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAppServer } from '../examples/backend/app.ts';
import { MemoryStore, createAppCheck, playIntegrityRequestHash, type AppCheckEvent } from '../src/index';
import { base64UrlEncode } from '../src/util/bytes';
import { createDeviceKey, createFakeApple, createFakePlayIntegrity, makeProof } from './helpers';

// The example backend, served by node:http on a free port and called over the network.
const PACKAGE = 'com.example.app';
const APP_ID = 'ABCDE12345.com.example.app';
const DEBUG_TOKEN = 'd3b07384-d9a0-4c9b-8f1e-2a7d0f3b9c11';

let server: Server;
let base: string;
let apple: Awaited<ReturnType<typeof createFakeApple>>;
let play: Awaited<ReturnType<typeof createFakePlayIntegrity>>;

beforeAll(async () => {
  apple = await createFakeApple();
  play = await createFakePlayIntegrity();
  const appCheck = createAppCheck({
    secret: 'backend-secret-backend-secret-backend-01',
    store: new MemoryStore(),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    android: {
      packageName: PACKAGE,
      certificateSha256Digests: ['07'.repeat(32)],
      playIntegrity: { responseKeys: play.responseKeys },
    },
    debugTokens: [DEBUG_TOKEN],
  });
  server = createAppServer(appCheck);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

async function post(path: string, body: unknown) {
  const response = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: response.status, body: (await response.json()) as any };
}

async function challenge(): Promise<string> {
  return (await post('/app-check/challenge', {})).body.challenge;
}

async function call(
  token: string,
  sign: ((message: string) => Promise<string>) | undefined,
  method: string,
  path: string,
  body?: string,
  authorization?: { signed: string; sent: string },
) {
  const headers: Record<string, string> = { 'x-app-check': token, 'content-type': 'application/json' };
  if (authorization) headers.authorization = authorization.sent;
  if (sign) {
    headers['x-app-check-proof'] = await makeProof(sign, { host: new URL(base).host, method, path, body, authorization: authorization?.signed });
  }
  const response = await fetch(base + path, { method, headers, body });
  return { status: response.status, body: (await response.json()) as any };
}

describe('example backend (node:http)', () => {
  it('registers an iOS device and serves it signed requests', async () => {
    const device = await apple.createDevice(APP_ID);
    const first = await challenge();
    const attest = await post('/app-check/ios/attest', { keyId: device.keyId, challenge: first, attestation: await device.attest(first) });
    expect(attest.status).toBe(200);

    const hello = await call(attest.body.token, (message) => device.assert(message), 'GET', '/api/hello?lang=vi');
    expect(hello).toMatchObject({ status: 200, body: { hello: 'ios', app: APP_ID, debug: false } });
  });

  it('registers an Android device through Play Integrity and checks the body it signed', async () => {
    const key = await createDeviceKey();
    const first = await challenge();
    const hash = await playIntegrityRequestHash(first, key.spki);
    const integrityToken = await play.token({
      requestDetails: { requestPackageName: PACKAGE, nonce: hash, timestampMillis: String(Date.now()) },
      appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', packageName: PACKAGE, certificateSha256Digest: [base64UrlEncode(new Uint8Array(32).fill(7))] },
      deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
    });
    const exchange = await post('/app-check/android/play-integrity', {
      challenge: first,
      integrityToken,
      publicKey: key.publicKey,
      signature: await key.sign(first),
    });
    expect(exchange.status).toBe(200);

    const order = await call(exchange.body.token, key.sign, 'POST', '/api/orders', '{"item":42}');
    expect(order).toMatchObject({ status: 201, body: { device: `android:${exchange.body.keyId}`, order: { item: 42 } } });

    // The proof signs the Authorization header the app sent, and no other.
    const signed = { signed: 'Bearer user-1', sent: 'Bearer user-1' };
    expect(await call(exchange.body.token, key.sign, 'POST', '/api/orders', '{"item":42}', signed)).toMatchObject({ status: 201 });
    const swapped = await call(exchange.body.token, key.sign, 'POST', '/api/orders', '{"item":42}', { ...signed, sent: 'Bearer user-2' });
    expect([swapped.status, swapped.body.error.code]).toEqual([401, 'proof_invalid']);

    const second = await challenge();
    const refreshed = await post('/app-check/android/assert', { keyId: exchange.body.keyId, challenge: second, signature: await key.sign(second) });
    expect(refreshed.status).toBe(200);

    // A proof for one body does not cover another.
    const proof = await makeProof(key.sign, { host: new URL(base).host, method: 'POST', path: '/api/orders', body: '{"item":42}' });
    const tampered = await fetch(`${base}/api/orders`, {
      method: 'POST',
      headers: { 'x-app-check': exchange.body.token, 'x-app-check-proof': proof },
      body: '{"item":43}',
    });
    expect([tampered.status, ((await tampered.json()) as any).error.code]).toEqual([401, 'proof_invalid']);

    // The server takes one Android flow only.
    const third = await challenge();
    const other = await post('/app-check/android/key-attestation', { challenge: third, certificateChain: ['AAAA', 'AAAA'], signature: 'AAAA' });
    expect([other.status, other.body.error.code]).toEqual([404, 'platform_not_configured']);
  });

  it('lets debug builds through without proofs', async () => {
    const exchange = await post('/app-check/debug', { debugToken: DEBUG_TOKEN, platform: 'android' });
    expect(exchange.status).toBe(200);
    const order = await call(exchange.body.token, undefined, 'POST', '/api/orders', '{"item":1}');
    expect(order).toMatchObject({ status: 201, body: { device: expect.stringMatching(/^debug:/) } });
  });

  it('answers failures with the library error format', async () => {
    const noToken = await fetch(`${base}/api/hello`);
    expect([noToken.status, ((await noToken.json()) as any).error.code]).toEqual([401, 'token_missing']);

    const get = await fetch(`${base}/app-check/challenge`);
    expect([get.status, get.headers.get('allow')]).toEqual([405, 'POST']);

    const notJson = await fetch(`${base}/app-check/ios/attest`, { method: 'POST', body: '{nope' });
    expect([notJson.status, ((await notJson.json()) as any).error.code]).toEqual([400, 'invalid_request']);

    const tooLarge = await fetch(`${base}/app-check/ios/attest`, { method: 'POST', body: 'x'.repeat(70_000) });
    expect([tooLarge.status, ((await tooLarge.json()) as any).error.code]).toEqual([413, 'payload_too_large']);

    expect((await post('/app-check/nope', {})).status).toBe(404);
    expect((await fetch(`${base}/elsewhere`)).status).toBe(404);
  });

  it('reads the request target as a path, whatever it looks like', async () => {
    // Two leading slashes do not name another host, and a target no URL can hold is no server error.
    for (const path of ['//evil.example/api/hello', '//[bad', '//api/hello']) {
      const response = await fetch(base + path);
      expect([path, response.status, ((await response.json()) as any).error.code]).toEqual([path, 404, 'not_found']);
    }
    // An absolute-form target, which a client's URL parser would not send.
    const { hostname, port } = new URL(base);
    const answer = await new Promise<string>((resolve, reject) => {
      const socket = connect(Number(port), hostname, () => socket.write('GET http://evil.example/api/hello HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n'));
      let received = '';
      socket.on('data', (chunk) => (received += chunk));
      socket.on('end', () => resolve(received));
      socket.on('error', reject);
    });
    expect(answer).toMatch(/^HTTP\/1\.1 400 /);
    expect(answer).toContain('"invalid_request"');
  });
});

describe('example backend in log-only mode', () => {
  let relaxed: Server;
  let relaxedBase: string;
  const events: AppCheckEvent[] = [];

  beforeAll(async () => {
    relaxed = createAppServer(
      createAppCheck({
        secret: 'backend-secret-backend-secret-backend-01',
        store: new MemoryStore(),
        ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
        enforce: false,
        onEvent: (event) => void events.push(event),
      }),
    );
    await new Promise<void>((resolve) => relaxed.listen(0, '127.0.0.1', resolve));
    relaxedBase = `http://127.0.0.1:${(relaxed.address() as AddressInfo).port}`;
  });

  afterAll(() => new Promise<void>((resolve) => relaxed.close(() => resolve())));

  it('serves failed requests unverified, with no caller, and reports them', async () => {
    const hello = await fetch(`${relaxedBase}/api/hello`);
    expect([hello.status, await hello.json()]).toEqual([200, { hello: null, verified: false }]);
    const order = await fetch(`${relaxedBase}/api/orders`, { method: 'POST', headers: { 'x-app-check': 'forged' }, body: '{"item":1}' });
    expect([order.status, await order.json()]).toEqual([201, { device: null, order: { item: 1 } }]);
    expect(events.map((event) => [event.route, event.ok, event.enforced, event.code, event.method, event.path])).toEqual([
      ['request', false, false, 'token_missing', 'GET', '/api/hello'],
      ['request', false, false, 'token_invalid', 'POST', '/api/orders'],
    ]);

    // The handler's own body limit still applies: it is not an app check.
    const huge = await fetch(`${relaxedBase}/api/orders`, { method: 'POST', body: 'x'.repeat(1024 * 1024 + 1) });
    expect([huge.status, ((await huge.json()) as any).error.code]).toEqual([413, 'payload_too_large']);

    // Exchanges are not relaxed.
    const attest = await fetch(`${relaxedBase}/app-check/ios/attest`, {
      method: 'POST',
      body: JSON.stringify({ keyId: 'AAAA', challenge: 'made-up', attestation: 'AAAA' }),
    });
    expect(attest.status).toBe(400);
  });
});
