import { beforeAll, describe, expect, it } from 'vitest';
import { MemoryStore, createAppCheck, type AppCheck, type AppCheckConfig, type AppCheckEvent } from '../src/index';
import { createFakeApple, type FakeApple } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const APP_ID = 'ABCDE12345.com.example.app';
const PACKAGE = 'com.example.app';
const DEBUG_TOKEN = '6f1c2f0e-8f0b-4d0a-9f55-2a7d0f3b9c11';
const OTHER_DEBUG_TOKEN = '0b9d6c52-51a4-4c0e-b1b0-7f8f2f3f4a22';

let apple: FakeApple;
let events: AppCheckEvent[];

function build(overrides: Partial<AppCheckConfig> = {}): AppCheck {
  return createAppCheck({
    secret: SECRET,
    store: new MemoryStore(),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    android: { packageName: PACKAGE, certificateSha256Digests: ['07'.repeat(32)], keyAttestation: { revocationList: false } },
    debugTokens: [DEBUG_TOKEN, OTHER_DEBUG_TOKEN],
    onEvent: (event) => void events.push(event),
    ...overrides,
  });
}

const json = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

beforeAll(async () => {
  apple = await createFakeApple();
});

describe('debug tokens', () => {
  it('exchanges a registered debug token for an app token on either platform', async () => {
    events = [];
    const service = build();

    const ios = await service.exchangeDebugToken({ debugToken: DEBUG_TOKEN, platform: 'ios' });
    expect(ios.expiresIn).toBe(3600);
    const iosToken = await service.verifyToken(ios.token);
    expect(iosToken).toMatchObject({ platform: 'ios', appId: APP_ID, debug: true, development: false, proofKey: '' });
    expect(iosToken.deviceId).toMatch(/^debug:[A-Za-z0-9_-]{16}$/);
    expect(iosToken.deviceId).not.toContain(DEBUG_TOKEN.slice(0, 8));

    const android = await service.verifyToken(
      (await service.exchangeDebugToken({ debugToken: DEBUG_TOKEN, platform: 'android' })).token,
    );
    expect(android).toMatchObject({ platform: 'android', appId: PACKAGE, debug: true });
    // The id follows the debug secret, so each developer's token is told apart.
    expect(android.deviceId).toBe(iosToken.deviceId);
    const other = await service.verifyToken(
      (await service.exchangeDebugToken({ debugToken: OTHER_DEBUG_TOKEN, platform: 'ios' })).token,
    );
    expect(other.deviceId).not.toBe(iosToken.deviceId);

    expect(events).toHaveLength(3);
    expect(events[0]).toMatchObject({ route: 'debug', platform: 'ios', ok: true, deviceId: iosToken.deviceId, appId: APP_ID });
  });

  it('rejects debug tokens that are not registered', async () => {
    events = [];
    const service = build();
    await expect(service.exchangeDebugToken({ debugToken: 'f'.repeat(36), platform: 'ios' })).rejects.toMatchObject({
      code: 'attestation_rejected',
      status: 403,
    });
    expect(events).toMatchObject([{ route: 'debug', ok: false, code: 'attestation_rejected' }]);

    for (const body of [{ platform: 'ios' }, { debugToken: 42, platform: 'ios' }, { debugToken: DEBUG_TOKEN }, { debugToken: DEBUG_TOKEN, platform: 'web' }]) {
      expect(await service.handle('debug', body)).toMatchObject({ status: 400, body: { error: { code: 'invalid_request' } } });
    }
  });

  it('answers as a missing route when debug tokens are not configured', async () => {
    events = [];
    for (const debugTokens of [undefined, [], ['', '  ']]) {
      const service = build({ debugTokens });
      expect(await service.handle('debug', { debugToken: DEBUG_TOKEN, platform: 'ios' })).toMatchObject({
        status: 404,
        body: { error: { code: 'not_found', message: 'Not found.' } },
      });
      expect(await service.handle('debug', {})).toMatchObject({ status: 404 });
    }
  });

  it('needs the platform to be configured', async () => {
    events = [];
    const service = build({ android: undefined });
    await expect(service.exchangeDebugToken({ debugToken: DEBUG_TOKEN, platform: 'android' })).rejects.toMatchObject({
      code: 'platform_not_configured',
    });
  });

  it('refuses debug secrets that are too short to be secret', () => {
    expect(() => build({ debugTokens: ['debug'] })).toThrowError(/debugTokens/);
    expect(() => build({ debugTokens: [DEBUG_TOKEN, 'x'.repeat(31)] })).toThrowError(/debugTokens/);
    expect(() => build({ debugTokens: ['x'.repeat(257)] })).toThrowError(/debugTokens/);
  });

  it('accepts a list that came from a split environment variable', async () => {
    events = [];
    const service = build({ debugTokens: ` ${DEBUG_TOKEN} , ,${OTHER_DEBUG_TOKEN}\n`.split(',') });
    await expect(service.exchangeDebugToken({ debugToken: OTHER_DEBUG_TOKEN, platform: 'ios' })).resolves.toBeDefined();
  });

  it('is refused by a server that shares the secret but has no debug tokens', async () => {
    events = [];
    const development = build();
    const production = build({ debugTokens: undefined });
    const { token } = await development.exchangeDebugToken({ debugToken: DEBUG_TOKEN, platform: 'ios' });
    await expect(development.verifyToken(token)).resolves.toMatchObject({ debug: true });
    await expect(production.verifyToken(token)).rejects.toMatchObject({ code: 'token_invalid' });

    // Attested tokens are unaffected.
    const device = await apple.createDevice(APP_ID);
    const { challenge } = await development.createChallenge();
    const attested = await development.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    await expect(production.verifyToken(attested.token)).resolves.toMatchObject({ debug: false });
  });

  it('works over HTTP, without a request proof', async () => {
    events = [];
    const service = build();
    const url = (path: string) => `https://api.example.com${path}`;

    const exchange = await service.fetch(new Request(url('/app-check/debug'), json({ debugToken: DEBUG_TOKEN, platform: 'ios' })));
    expect(exchange.status).toBe(200);
    expect(exchange.headers.get('cache-control')).toBe('no-store');
    const { token } = (await exchange.json()) as { token: string };

    const request = new Request(url('/api/echo'), { ...json({ hello: 1 }), headers: { 'X-App-Check': token } });
    await expect(service.verifyRequest(request, { requireProof: true })).resolves.toMatchObject({ debug: true, platform: 'ios' });
    expect(await request.json()).toEqual({ hello: 1 });

    // Attested tokens on the same server still need their proof.
    const device = await apple.createDevice(APP_ID);
    const { challenge } = await service.createChallenge();
    const attested = await service.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const unsigned = new Request(url('/api/echo'), { ...json({ hello: 1 }), headers: { 'X-App-Check': attested.token } });
    await expect(service.verifyRequest(unsigned)).rejects.toMatchObject({ code: 'proof_missing', status: 401 });

    const wrong = await service.fetch(new Request(url('/app-check/debug'), json({ debugToken: 'f'.repeat(36), platform: 'ios' })));
    expect(wrong.status).toBe(403);
  });

  it('verifyRequest() and fetch() handle debug tokens too', async () => {
    events = [];
    const service = build();
    const exchange = await service.fetch(
      new Request('https://api.example.com/app-check/debug', json({ debugToken: DEBUG_TOKEN, platform: 'android' })),
      { basePath: '/app-check' },
    );
    expect(exchange.status).toBe(200);
    const { token } = (await exchange.json()) as { token: string };
    const caller = await service.verifyRequest(
      new Request('https://api.example.com/api/thing', { headers: { 'X-App-Check': token } }),
      { requireProof: true },
    );
    expect(caller).toMatchObject({ debug: true, platform: 'android', appId: PACKAGE });
  });
});
