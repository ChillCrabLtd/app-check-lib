import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MemoryStore,
  createAppCheck,
  type AppCheck,
  type AppCheckConfig,
  type AppCheckEvent,
  type AppCheckStore,
  type CheckInput,
} from '../src/index';
import { utf8 } from '../src/util/bytes';
import { PROOF_HOST, createFakeApple, createFakeKeystore, makeProof, type FakeApple, type FakeIosDevice, type FakeKeystoreKey } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const APP_ID = 'ABCDE12345.com.example.app';
const PACKAGE = 'com.example.app';

let clock = Date.now();
let events: AppCheckEvent[] = [];
let config: AppCheckConfig;
/** Enforcing, as by default. */
let enforcing: AppCheck;
/** `enforce: false`. Both share the secret, so either accepts the other's tokens. */
let logOnly: AppCheck;
let apple: FakeApple;
let ios: { device: FakeIosDevice; token: string };
let android: { key: FakeKeystoreKey; token: string; deviceId: string };

beforeAll(async () => {
  apple = await createFakeApple();
  const keystore = await createFakeKeystore();
  config = {
    secret: SECRET,
    store: new MemoryStore(() => clock),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    android: {
      packageName: PACKAGE,
      certificateSha256Digests: ['07'.repeat(32)],
      keyAttestation: { rootCertificates: [keystore.rootPem], revocationList: false },
    },
    now: () => clock,
    onEvent: (event) => void events.push(event),
  };
  enforcing = createAppCheck(config);
  logOnly = createAppCheck({ ...config, enforce: false });

  const device = await apple.createDevice(APP_ID);
  const first = await logOnly.createChallenge();
  ios = { device, token: (await logOnly.attestIos({ keyId: device.keyId, challenge: first.challenge, attestation: await device.attest(first.challenge) })).token };

  const { challenge } = await logOnly.createChallenge();
  const key = await keystore.createKey({ challenge, signatureDigest: new Uint8Array(32).fill(7) });
  const { token } = await logOnly.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
  android = { key, token, deviceId: (await logOnly.verifyToken(token)).deviceId };
});

beforeEach(() => {
  events = [];
});

const order = { host: PROOF_HOST, method: 'POST', path: '/api/orders?page=2', body: '{"item":42}', authorization: 'Bearer user-1' };

/** A `check` input for `order`, signed by `sign` when given. */
async function input(token: string | undefined, sign?: (message: string) => Promise<string>, changes: Partial<CheckInput> = {}): Promise<CheckInput> {
  return {
    token,
    proof: sign ? await makeProof(sign, order) : undefined,
    host: order.host,
    method: order.method,
    path: order.path,
    body: utf8(order.body),
    authorization: order.authorization,
    ...changes,
  };
}

describe('log-only mode (enforce: false)', () => {
  it('lets each failing request through unverified, without a caller, and reports it once', async () => {
    const otherDevice = (message: string) => ios.device.assert(message);
    const cases: Array<[string, CheckInput, string | undefined]> = [
      ['token_missing', await input(undefined), undefined],
      ['token_invalid', await input('not-a-token'), undefined],
      ['proof_missing', await input(android.token), android.deviceId],
      ['proof_invalid', await input(android.token, otherDevice), android.deviceId],
      ['proof_invalid', await input(android.token, android.key.sign, { body: utf8('{"item":43}') }), android.deviceId],
      ['proof_invalid', await input(android.token, android.key.sign, { authorization: 'Bearer user-2' }), android.deviceId],
    ];
    for (const [code, request, deviceId] of cases) {
      events = [];
      const result = await logOnly.check(request);
      expect(result, code).toEqual({ verified: false, error: expect.objectContaining({ code }) });
      expect(result).not.toHaveProperty('caller');
      expect(events, code).toEqual([
        expect.objectContaining({ route: 'request', ok: false, enforced: false, code, method: 'POST', path: '/api/orders' }),
      ]);
      // The event names the device a valid token claims, for logs; the result does not.
      expect(events[0]!.deviceId).toBe(deviceId);
    }
  });

  it('lets an expired token through unverified', async () => {
    const request = await input(android.token, android.key.sign);
    const now = clock;
    clock += 3 * 3600 * 1000;
    try {
      expect(await logOnly.check(request)).toEqual({ verified: false, error: expect.objectContaining({ code: 'token_expired' }) });
    } finally {
      clock = now;
    }
  });

  it('gives a request that passes the same caller as enforcing does', async () => {
    const caller = await logOnly.verifyToken(android.token);
    expect(await logOnly.check(await input(android.token, android.key.sign))).toEqual({ verified: true, caller });
    expect(await enforcing.check(await input(android.token, android.key.sign))).toEqual({ verified: true, caller });
    expect(await logOnly.check(await input(ios.token, (message) => ios.device.assert(message)))).toMatchObject({
      verified: true,
      caller: { platform: 'ios', appId: APP_ID },
    });
    expect(events).toEqual([
      expect.objectContaining({ route: 'request', ok: true, enforced: false, platform: 'android', appId: PACKAGE, deviceId: caller.deviceId }),
      expect.objectContaining({ route: 'request', ok: true, enforced: true, deviceId: caller.deviceId }),
      expect.objectContaining({ route: 'request', ok: true, enforced: false, platform: 'ios' }),
    ]);
  });

  it('never relaxes the exchanges: a device that fails attestation gets no token', async () => {
    const { challenge } = await logOnly.createChallenge();
    const foreign = await apple.createDevice('ABCDE12345.com.other.app');
    const attest = await logOnly.handle('ios/attest', { keyId: foreign.keyId, challenge, attestation: await foreign.attest(challenge) });
    expect(attest.status).toBe(403);
    expect(attest.body).not.toHaveProperty('token');

    const device = await apple.createDevice(APP_ID);
    const stale = await logOnly.handle('ios/attest', { keyId: device.keyId, challenge: 'made-up', attestation: await device.attest('made-up') });
    expect([stale.status, stale.body]).toEqual([400, { error: expect.objectContaining({ code: 'invalid_challenge' }) }]);

    const fresh = await logOnly.createChallenge();
    const unknown = await logOnly.handle('android/assert', { keyId: 'A'.repeat(43), challenge: fresh.challenge, signature: 'AAAA' });
    expect(unknown.status).toBe(401);
    expect((await logOnly.handle('debug', { debugToken: 'x'.repeat(40), platform: 'ios' })).status).toBe(404);
    // Exchange events carry no `enforced`: the mode has nothing to do with them.
    expect(events.filter((event) => event.route !== 'request').every((event) => !event.ok && event.enforced === undefined)).toBe(true);

    // The strict building blocks stay strict.
    await expect(logOnly.verifyToken(undefined)).rejects.toMatchObject({ code: 'token_missing' });
    const caller = await logOnly.verifyToken(android.token);
    await expect(logOnly.verifyProof(caller, await input(android.token))).rejects.toMatchObject({ code: 'proof_missing' });
    await expect(logOnly.verifyRequest(new Request(`https://${PROOF_HOST}/api/me`))).rejects.toMatchObject({ code: 'token_missing' });
  });

  it('lets the server\'s own failures through too, and reports them', async () => {
    // A store that is down when proofs are recorded (`oneTimeProofs`).
    const memory = new MemoryStore(() => clock);
    const down: AppCheckStore = {
      get: (key) => memory.get(key),
      put: (key, value, options) => memory.put(key, value, options),
      delete: (key) => memory.delete(key),
      add: (key, value, options) => (key.startsWith('proof:') ? Promise.reject(new Error('store is down')) : memory.add(key, value, options)),
    };
    const strict = createAppCheck({ ...config, store: down, oneTimeProofs: true });
    const relaxed = createAppCheck({ ...config, store: down, oneTimeProofs: true, enforce: false });
    await expect(strict.check(await input(android.token, android.key.sign))).rejects.toThrow('store is down');
    expect(await relaxed.check(await input(android.token, android.key.sign))).toEqual({
      verified: false,
      error: expect.objectContaining({ code: 'internal_error', message: 'store is down' }),
    });
    expect(events.map((event) => [event.enforced, event.code])).toEqual([
      [true, 'internal_error'],
      [false, 'internal_error'],
    ]);

    // So is a call that leaves out a required field.
    const { authorization: _, ...incomplete } = await input(android.token, android.key.sign);
    expect(await logOnly.check(incomplete as CheckInput)).toMatchObject({ verified: false, error: { code: 'misconfigured' } });
    await expect(enforcing.check(incomplete as CheckInput)).rejects.toMatchObject({ code: 'misconfigured' });
  });

  it('logs each request let through when no listener is set', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const { onEvent: _, ...quiet } = config;
      await createAppCheck({ ...quiet, enforce: false }).check(await input(undefined));
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]![0])).toContain('request POST /api/orders failed, let through unverified (log-only): token_missing');
      warn.mockClear();
      // Enforced rejections are the caller's to log, as before.
      await expect(createAppCheck(quiet).check(await input(undefined))).rejects.toMatchObject({ code: 'token_missing' });
      expect(warn).not.toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });

  it('is not affected by a listener that throws or rejects', async () => {
    const listeners = [
      () => {
        throw new Error('listener');
      },
      async () => {
        throw new Error('listener');
      },
    ];
    for (const onEvent of listeners) {
      const service = createAppCheck({ ...config, enforce: false, onEvent });
      expect(await service.check(await input(undefined))).toMatchObject({ verified: false });
      expect(await service.check(await input(android.token, android.key.sign))).toMatchObject({ verified: true });
    }
  });
});

describe('enforce', () => {
  it('is on by default: check throws what verifyToken and verifyProof throw', async () => {
    await expect(enforcing.check(await input(undefined))).rejects.toMatchObject({ code: 'token_missing', status: 401 });
    await expect(enforcing.check(await input(android.token))).rejects.toMatchObject({ code: 'proof_missing' });
    await expect(enforcing.check(await input(android.token, android.key.sign, { body: utf8('{"item":43}') }))).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    expect(events.map((event) => [event.route, event.ok, event.enforced, event.code])).toEqual([
      ['request', false, true, 'token_missing'],
      ['request', false, true, 'proof_missing'],
      ['request', false, true, 'proof_invalid'],
    ]);
  });

  it('stays on when set to null, as for unset', async () => {
    const service = createAppCheck({ ...config, enforce: null as never });
    await expect(service.check(await input(undefined))).rejects.toMatchObject({ code: 'token_missing' });
    await expect(service.check(await input(undefined), { enforce: null as never })).rejects.toMatchObject({ code: 'token_missing' });
  });

  it('can be overridden per call, with a boolean only', async () => {
    await expect(logOnly.check(await input(undefined), { enforce: true })).rejects.toMatchObject({ code: 'token_missing' });
    expect(await enforcing.check(await input(undefined), { enforce: false })).toMatchObject({ verified: false });
    // Unset per call: the configured mode.
    expect(await logOnly.check(await input(undefined), { enforce: undefined })).toMatchObject({ verified: false });
    await expect(enforcing.check(await input(undefined), {})).rejects.toMatchObject({ code: 'token_missing' });
    expect(events.map((event) => event.enforced)).toEqual([true, false, false, true]);
    await expect(logOnly.check(await input(undefined), { enforce: 'true' as never })).rejects.toMatchObject({ code: 'misconfigured' });
  });

  it('applies to checkRequest, which leaves the body readable, after a failure too', async () => {
    const url = `https://${PROOF_HOST}${order.path}`;
    const headers = (proof: string) => ({ 'x-app-check': android.token, 'x-app-check-proof': proof, authorization: order.authorization });
    const proof = await makeProof(android.key.sign, order);

    const ok = new Request(url, { method: 'POST', headers: headers(proof), body: order.body });
    expect(await logOnly.checkRequest(ok)).toMatchObject({ verified: true, caller: { deviceId: android.deviceId } });
    expect(await ok.text()).toBe(order.body);

    const tampered = new Request(url, { method: 'POST', headers: headers(proof), body: '{"item":43}' });
    expect(await logOnly.checkRequest(tampered)).toMatchObject({ verified: false, error: { code: 'proof_invalid' } });
    expect(await tampered.text()).toBe('{"item":43}');

    const large = 'x'.repeat(1000);
    const big = new Request(url, { method: 'POST', headers: headers(await makeProof(android.key.sign, { ...order, body: large })), body: large });
    expect(await logOnly.checkRequest(big, { maxBodyBytes: 100 })).toMatchObject({ verified: false, error: { code: 'payload_too_large' } });
    expect(await big.text()).toBe(large);
    expect(events.at(-1)).toMatchObject({ route: 'request', ok: false, enforced: false, method: 'POST', path: '/api/orders', deviceId: android.deviceId });

    const strict = new Request(url, { method: 'POST', headers: headers(proof), body: '{"item":43}' });
    await expect(enforcing.checkRequest(strict)).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(logOnly.checkRequest(new Request(url, { method: 'POST', headers: headers(proof), body: '{}' }), { enforce: true })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
  });
});
