import { beforeAll, describe, expect, it } from 'vitest';
import { MemoryStore, createAppCheck, type AppCheck } from '../src/index';
import { createFakeApple, type FakeApple } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const APP_ID = 'ABCDE12345.com.example.app';

let apple: FakeApple;
let service: AppCheck;
let validToken: string;

beforeAll(async () => {
  apple = await createFakeApple();
  service = createAppCheck({
    secret: SECRET,
    store: new MemoryStore(),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
  });
  const device = await apple.createDevice(APP_ID);
  const { challenge } = await service.createChallenge();
  validToken = (await service.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) })).token;
});

const json = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

describe('Web-standard handlers', () => {
  const url = (path: string) => `https://api.example.com${path}`;
  const exchange = (path: string, init: RequestInit = { method: 'POST' }) =>
    service.fetch(new Request(url(path), init), { basePath: '/app-check' });

  it('serves the exchange routes', async () => {
    const challengeResponse = await exchange('/app-check/challenge');
    expect(challengeResponse.status).toBe(200);
    expect(challengeResponse.headers.get('cache-control')).toBe('no-store');
    const { challenge, expiresIn } = (await challengeResponse.json()) as any;
    expect(expiresIn).toBe(300);

    const device = await apple.createDevice(APP_ID);
    const attest = await exchange('/app-check/ios/attest', json({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }));
    expect(attest.status).toBe(200);
    const { token } = (await attest.json()) as any;

    const caller = await service.verifyRequest(new Request(url('/api/me'), { headers: { 'X-App-Check': token } }), { requireProof: false });
    expect(caller).toMatchObject({ platform: 'ios', appId: APP_ID });
  });

  it('caps the fields of an exchange called directly, as handle() does', async () => {
    const device = await apple.createDevice(APP_ID);
    const { challenge } = await service.createChallenge();
    const tooLong = (name: string) => ({ code: 'invalid_request', status: 400, message: `${name} is too long` });
    await expect(service.attestIos({ keyId: device.keyId, challenge, attestation: 'A'.repeat(32_769) })).rejects.toMatchObject(tooLong('attestation'));
    await expect(service.attestIos({ keyId: 'A'.repeat(129), challenge, attestation: 'AAAA' })).rejects.toMatchObject(tooLong('keyId'));
    await service.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const next = (await service.createChallenge()).challenge;
    await expect(service.assertIos({ keyId: device.keyId, challenge: next, assertion: 'A'.repeat(4097) })).rejects.toMatchObject(tooLong('assertion'));
    // Padding in the middle of a field is not base64.
    await expect(service.attestIos({ keyId: 'AA=AA', challenge: next, attestation: 'AAAA' })).rejects.toMatchObject({
      code: 'invalid_request',
      message: 'keyId is not valid base64',
    });
    // Both ways in answer alike.
    const handled = await service.handle('ios/attest', { keyId: device.keyId, challenge: next, attestation: 'A'.repeat(32_769) });
    expect([handled.status, handled.body]).toEqual([400, { error: { code: 'invalid_request', message: expect.any(String) } }]);
  });

  it('rejects API requests without a valid token and hides the reason', async () => {
    const reject = async (headers: Record<string, string>) => {
      try {
        await service.verifyRequest(new Request(url('/api/me'), { headers }), { requireProof: false });
      } catch (error) {
        return service.errorResult(error);
      }
      throw new Error('accepted');
    };
    expect(await reject({})).toMatchObject({
      status: 401,
      body: { error: { code: 'token_missing', message: 'An app check token is required.' } },
    });
    expect(await reject({ 'X-App-Check': `${validToken}x` })).toMatchObject({
      status: 401,
      body: { error: { code: 'token_invalid', message: 'The app check token is invalid.' } },
    });
  });

  it('requires a request proof unless told otherwise, and reads a custom header', async () => {
    const request = () => new Request(url('/api/me'), { headers: { 'X-Device-Token': validToken } });
    await expect(service.verifyRequest(request(), { header: 'X-Device-Token' })).rejects.toMatchObject({ code: 'proof_missing' });
    await expect(service.verifyRequest(request(), { header: 'X-Device-Token', requireProof: false })).resolves.toMatchObject({
      platform: 'ios',
    });
    await expect(service.verifyRequest(request(), { requireProof: false })).rejects.toMatchObject({ code: 'token_missing' });
  });

  it('maps exchange failures to status codes without leaking details', async () => {
    const { challenge } = (await (await exchange('/app-check/challenge')).json()) as any;

    const cases: Array<[string, RequestInit, number, string]> = [
      ['/app-check/ios/attest', json({ keyId: 'AAAA', challenge }), 400, 'invalid_request'],
      ['/app-check/ios/attest', { method: 'POST', body: '{not json' }, 400, 'invalid_request'],
      ['/app-check/ios/attest', json([1, 2]), 400, 'invalid_request'],
      ['/app-check/ios/attest', json({ keyId: 'A'.repeat(43), challenge: 'bogus', attestation: 'AAAA' }), 400, 'invalid_challenge'],
      ['/app-check/ios/attest', json({ keyId: 'A'.repeat(43), challenge, attestation: 'AAAA' }), 403, 'attestation_rejected'],
      ['/app-check/ios/assert', json({ keyId: 'A'.repeat(43), challenge, assertion: 'AAAA' }), 401, 'unknown_key'],
      ['/app-check/android/key-attestation', json({ challenge, certificateChain: ['AAAA', 'AAAA'], signature: 'AAAA' }), 404, 'platform_not_configured'],
      [
        '/app-check/android/play-integrity',
        json({ challenge, integrityToken: 'a.b.c.d.e', publicKey: 'AAAA', signature: 'AAAA' }),
        404,
        'platform_not_configured',
      ],
      ['/app-check/ios/attest', json({ keyId: 'A'.repeat(43), challenge, attestation: 'A'.repeat(70_000) }), 400, 'invalid_request'],
    ];
    for (const [path, init, status, code] of cases) {
      const response = await exchange(path, init);
      const body = (await response.json()) as any;
      expect([path, response.status, body.error.code]).toEqual([path, status, code]);
      expect(body.error.message).not.toMatch(/nonce|certificate|CBOR|malformed:/);
    }
    expect((await exchange('/app-check/nope')).status).toBe(404);
  });
});

describe('framework-neutral handlers', () => {
  it('fetch() routes by base path', async () => {
    const ok = await service.fetch(new Request('https://api.example.com/v1/app-check/challenge', { method: 'POST' }), {
      basePath: '/v1/app-check',
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('content-type')).toContain('application/json');
    expect(((await ok.json()) as any).challenge).toEqual(expect.any(String));

    const outside = await service.fetch(new Request('https://api.example.com/other/challenge', { method: 'POST' }), {
      basePath: '/v1/app-check',
    });
    expect(outside.status).toBe(404);
  });

  it('fetch() matches by suffix when no base path is given', async () => {
    const response = await service.fetch(new Request('https://api.example.com/anything/ios/assert', json({})));
    expect(response.status).toBe(400);
    expect((await service.fetch(new Request('https://api.example.com/anything/else', json({})))).status).toBe(404);
  });

  it('only accepts POST', async () => {
    const response = await service.fetch(new Request('https://api.example.com/app-check/challenge'));
    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('POST');
  });

  it('handle() works with a pre-parsed body, as Express or Fastify would call it', async () => {
    const challenge = await service.handle('challenge', undefined);
    expect(challenge).toMatchObject({ status: 200, body: { expiresIn: 300 } });
    const failed = await service.handle('/ios/assert/', { keyId: 'A'.repeat(43), challenge: challenge.body.challenge, assertion: 'AAAA' });
    expect(failed).toMatchObject({ status: 401, body: { error: { code: 'unknown_key' } } });
  });

  it('adds Retry-After when the provider says when to come back', async () => {
    const { AppCheckError } = await import('../src/index');
    const result = service.errorResult(new AppCheckError('provider_unavailable', 'status list unavailable', { retryAfterSeconds: 42 }));
    expect(result).toMatchObject({ status: 503, headers: { 'retry-after': '42' } });
    expect(service.errorResult(new Error('boom'))).toMatchObject({ status: 500, body: { error: { code: 'internal_error' } } });
  });

  it('exposes failure reasons only when asked to', async () => {
    const verbose = createAppCheck({ secret: SECRET, exposeErrorDetails: true });
    const result = await verbose.handle('ios/attest', { keyId: 'AAAA', challenge: 'x.y.z', attestation: 'AAAA' });
    expect((result.body.error as any).message).toBe('ios is not configured');
  });
});
