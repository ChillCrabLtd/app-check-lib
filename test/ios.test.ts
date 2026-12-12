import { beforeAll, describe, expect, it } from 'vitest';
import {
  AppCheckError,
  MemoryStore,
  createAppCheck,
  type AppCheckConfig,
  type AppCheckEvent,
  type AppCheckStore,
  type IosAttestationContext,
  verifyAssertion,
} from '../src/index';
import { base64Decode, utf8 } from '../src/util/bytes';
import { sha256 } from '../src/util/crypto';
import { createFakeApple, type FakeApple } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const TEAM = 'ABCDE12345';
const BUNDLE = 'com.example.app';
const APP_ID = `${TEAM}.${BUNDLE}`;

let apple: FakeApple;
beforeAll(async () => {
  apple = await createFakeApple();
});

function setup(overrides: Partial<AppCheckConfig> = {}, ios: Partial<NonNullable<AppCheckConfig['ios']>> = {}) {
  let clock = Date.now();
  const store = new MemoryStore(() => clock);
  const events: AppCheckEvent[] = [];
  const appCheck = createAppCheck({
    secret: SECRET,
    store,
    ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: apple.rootPem, ...ios },
    onEvent: (event) => events.push(event),
    now: () => clock,
    ...overrides,
  });
  return { appCheck, store, events, advance: (seconds: number) => (clock += seconds * 1000) };
}

const challengeOf = async (appCheck: ReturnType<typeof createAppCheck>) => (await appCheck.createChallenge()).challenge;

describe('iOS App Attest flow', () => {
  it('attests a key, then refreshes tokens with assertions', async () => {
    const { appCheck, events } = setup();
    const device = await apple.createDevice(APP_ID);

    const challenge = await challengeOf(appCheck);
    const attested = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    expect(attested.expiresIn).toBe(3600);
    const token = await appCheck.verifyToken(attested.token);
    expect(token).toMatchObject({ platform: 'ios', appId: APP_ID, development: false });
    expect(token.deviceId).toMatch(/^ios:/);

    for (let i = 0; i < 3; i++) {
      const next = await challengeOf(appCheck);
      const refreshed = await appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion: await device.assert(next) });
      expect((await appCheck.verifyToken(refreshed.token)).deviceId).toBe(token.deviceId);
    }
    expect(events.map((e) => [e.route, e.ok])).toEqual([
      ['ios/attest', true],
      ['ios/assert', true],
      ['ios/assert', true],
      ['ios/assert', true],
    ]);
  });

  it('accepts the URL-safe spelling of the key identifier', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const next = await challengeOf(appCheck);
    const urlSafe = device.keyId.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    await expect(appCheck.assertIos({ keyId: urlSafe, challenge: next, assertion: await device.assert(next) })).resolves.toBeDefined();
  });

  it('runs checkAttestation on new keys with Apple\'s receipt, where false and throwing both reject', async () => {
    const seen: IosAttestationContext[] = [];
    const { appCheck } = setup({}, { checkAttestation: (context) => (seen.push(context), true) });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    expect(seen).toEqual([
      {
        appId: APP_ID,
        keyId: device.keyId,
        publicKey: expect.any(Uint8Array),
        environment: 'production',
        receipt: utf8('fake-receipt'),
        extensions: {},
      },
    ]);
    // Only new keys: refreshes do not run it.
    const next = await challengeOf(appCheck);
    await appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion: await device.assert(next) });
    expect(seen).toHaveLength(1);

    const refusing = setup({}, { checkAttestation: () => false });
    const throwing = setup({}, {
      checkAttestation: () => {
        throw new Error('too many keys for this device');
      },
    });
    for (const [{ appCheck: service, store }, reason] of [
      [refusing, 'attestation rejected by checkAttestation'],
      [throwing, 'too many keys for this device'],
    ] as const) {
      const other = await apple.createDevice(APP_ID);
      const otherChallenge = await challengeOf(service);
      const input = { keyId: other.keyId, challenge: otherChallenge, attestation: await other.attest(otherChallenge) };
      await expect(service.attestIos(input)).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining(reason) });
      expect(await service.handle('ios/attest', input)).toMatchObject({ status: 403 });
      expect(await store.get(`ios:${Buffer.from(other.keyId, 'base64').toString('base64url')}`)).toBeNull();
    }
  });

  it('lets checkAttestation answer with its own error, e.g. while Apple is unreachable', async () => {
    let calls = 0;
    const { appCheck } = setup({}, {
      checkAttestation: () => {
        if (++calls === 1) throw new AppCheckError('provider_unavailable', 'Apple did not answer');
        return true;
      },
    });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const input = { keyId: device.keyId, challenge, attestation: await device.attest(challenge) };
    expect(await appCheck.handle('ios/attest', input)).toMatchObject({ status: 503, body: { error: { code: 'provider_unavailable' } } });
    // Nothing was used up: the same attestation goes through on retry.
    await expect(appCheck.attestIos(input)).resolves.toBeDefined();
  });

  it('keeps the challenge usable when the key cannot be stored', async () => {
    const store = new MemoryStore();
    let failures = 1;
    const flaky: AppCheckStore = {
      get: (key) => store.get(key),
      add: (key, value, options) => store.add(key, value, options),
      delete: (key) => store.delete(key),
      put: async (key, value, options) => {
        if (key.startsWith('ios:') && failures-- > 0) throw new Error('store is down');
        return store.put(key, value, options);
      },
    };
    const { appCheck } = setup({ store: flaky });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const input = { keyId: device.keyId, challenge, attestation: await device.attest(challenge) };
    await expect(appCheck.attestIos(input)).rejects.toMatchObject({ code: 'internal_error' });
    await expect(appCheck.attestIos(input)).resolves.toBeDefined();
    await expect(appCheck.attestIos(input)).rejects.toMatchObject({ code: 'invalid_challenge' });
  });

  it('rejects a replayed assertion (counter must increase)', async () => {
    // With challenge reuse allowed, the counter is what stops the replay.
    const { appCheck } = setup({ oneTimeChallenges: false });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    const next = await challengeOf(appCheck);
    const assertion = await device.assert(next);
    await appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion });
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion })).rejects.toMatchObject({
      code: 'assertion_rejected',
      message: expect.stringContaining('counter'),
    });
  });

  it('rejects an assertion signed by another device key', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const intruder = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const next = await challengeOf(appCheck);
    await expect(
      appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion: await intruder.assert(next) }),
    ).rejects.toMatchObject({ code: 'assertion_rejected' });
  });

  it('rejects an assertion made for a different challenge', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const signed = await challengeOf(appCheck);
    const presented = await challengeOf(appCheck);
    await expect(
      appCheck.assertIos({ keyId: device.keyId, challenge: presented, assertion: await device.assert(signed) }),
    ).rejects.toMatchObject({ code: 'assertion_rejected' });
  });

  it('asks an unknown key to attest', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await expect(
      appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) }),
    ).rejects.toMatchObject({ code: 'unknown_key', status: 401 });
  });

  it('rejects an attestation from another app', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(`${TEAM}.com.example.clone`);
    const challenge = await challengeOf(appCheck);
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('different app') });
  });

  it('rejects an attestation bound to another challenge', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const attestation = await device.attest(await challengeOf(appCheck));
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge: await challengeOf(appCheck), attestation }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('nonce') });
  });

  it('rejects a chain that does not lead to the configured root', async () => {
    const otherApple = await createFakeApple();
    const { appCheck } = setup();
    const device = await otherApple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('certificate chain') });
  });

  it('rejects a credential certificate that is a CA', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID, { credentialIsCa: true });
    const challenge = await challengeOf(appCheck);
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('credential certificate is a CA') });
  });

  it('turns away an attestation replayed against a new challenge before checking its chain', async () => {
    const { appCheck } = setup();
    const otherApple = await createFakeApple();
    // Signed by an unknown CA, so the chain would fail too: the cheaper nonce check answers first.
    const device = await otherApple.createDevice(APP_ID);
    const attestation = await device.attest(await challengeOf(appCheck));
    await expect(appCheck.attestIos({ keyId: device.keyId, challenge: await challengeOf(appCheck), attestation })).rejects.toMatchObject({
      code: 'attestation_rejected',
      message: expect.stringContaining('nonce does not match'),
    });
  });

  it('rejects an expired credential certificate', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID, { certificateNotBefore: new Date(Date.now() - 10 * 86_400_000) });
    const challenge = await challengeOf(appCheck);
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('expired') });
  });

  it.each(['development', 'sandbox'] as const)('only accepts %s-environment keys when allowed', async (environment) => {
    const device = await apple.createDevice(APP_ID, { environment });
    const strict = setup();
    let challenge = await challengeOf(strict.appCheck);
    await expect(
      strict.appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected' });

    const lenient = setup({}, { allowDevelopment: true });
    challenge = await challengeOf(lenient.appCheck);
    const result = await lenient.appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    expect((await lenient.appCheck.verifyToken(result.token)).development).toBe(true);
  });

  it('refuses development tokens on a server that does not allow development keys', async () => {
    const device = await apple.createDevice(APP_ID, { environment: 'development' });
    const development = setup({}, { allowDevelopment: true });
    const challenge = await challengeOf(development.appCheck);
    const { token } = await development.appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    // Same secret, production policy.
    const production = setup();
    await expect(production.appCheck.verifyToken(token)).rejects.toMatchObject({
      code: 'token_invalid',
      message: expect.stringContaining('development'),
    });
    // A verify-only service can opt in explicitly.
    const verifier = createAppCheck({ secret: SECRET, acceptDevelopmentTokens: true });
    await expect(verifier.verifyToken(token)).resolves.toMatchObject({ development: true });
    await expect(createAppCheck({ secret: SECRET }).verifyToken(token)).rejects.toMatchObject({ code: 'token_invalid' });
  });

  it('asks for a new attestation after ios.reattestAfterSeconds, when set', async () => {
    const { appCheck, advance } = setup({}, { reattestAfterSeconds: 1000 });
    const device = await apple.createDevice(APP_ID);
    let challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    advance(999);
    challenge = await challengeOf(appCheck);
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) })).resolves.toBeDefined();
    advance(1); // in use the whole time, but attested 1000s ago
    challenge = await challengeOf(appCheck);
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) })).rejects.toMatchObject({
      code: 'reattestation_required',
      status: 401,
    });

    // Without the option a key in use never has to attest again.
    const relaxed = setup();
    const other = await apple.createDevice(APP_ID);
    challenge = await challengeOf(relaxed.appCheck);
    await relaxed.appCheck.attestIos({ keyId: other.keyId, challenge, attestation: await other.attest(challenge) });
    for (let i = 0; i < 5; i++) {
      relaxed.advance(80 * 86_400);
      challenge = await challengeOf(relaxed.appCheck);
      await expect(relaxed.appCheck.assertIos({ keyId: other.keyId, challenge, assertion: await other.assert(challenge) })).resolves.toBeDefined();
    }
  });

  it('enforces validation categories when configured', async () => {
    const { appCheck, events } = setup({}, { allowedValidationCategories: [4] });
    const appStore = await apple.createDevice(APP_ID, { validationCategory: 4 });
    const sideloaded = await apple.createDevice(APP_ID, { validationCategory: 3 });
    const legacy = await apple.createDevice(APP_ID);

    let challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: appStore.keyId, challenge, attestation: await appStore.attest(challenge) });
    expect(events[0].extensions).toEqual({ validationCategory: 4, bundleVersion: '1.0' });

    for (const device of [sideloaded, legacy]) {
      challenge = await challengeOf(appCheck);
      await expect(
        appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
      ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('validation category') });
    }
  });

  it('holds registered keys to validation categories configured later', async () => {
    const { appCheck, store } = setup();
    const testFlight = await apple.createDevice(APP_ID, { validationCategory: 2 });
    const appStore = await apple.createDevice(APP_ID, { validationCategory: 4 });
    for (const device of [testFlight, appStore]) {
      const challenge = await challengeOf(appCheck);
      await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    }

    // Redeployed with the same store, now for App Store builds only.
    const storeOnly = createAppCheck({
      secret: SECRET,
      store,
      ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: apple.rootPem, allowedValidationCategories: [4] },
    });
    let next = await challengeOf(storeOnly);
    await expect(
      storeOnly.assertIos({ keyId: appStore.keyId, challenge: next, assertion: await appStore.assert(next) }),
    ).resolves.toBeDefined();
    next = await challengeOf(storeOnly);
    await expect(
      storeOnly.assertIos({ keyId: testFlight.keyId, challenge: next, assertion: await testFlight.assert(next) }),
    ).rejects.toMatchObject({ code: 'reattestation_required', status: 401, message: expect.stringContaining('validation category 2') });
  });

  it('sends development keys back to attest once development keys are refused, and forgets keys of a removed app', async () => {
    const { appCheck, store } = setup({}, { allowDevelopment: true });
    const device = await apple.createDevice(APP_ID, { environment: 'development' });
    const challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    const production = createAppCheck({ secret: SECRET, store, ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: apple.rootPem } });
    let next = await challengeOf(production);
    await expect(
      production.assertIos({ keyId: device.keyId, challenge: next, assertion: await device.assert(next) }),
    ).rejects.toMatchObject({ code: 'reattestation_required', message: expect.stringContaining('development') });

    const otherApp = createAppCheck({
      secret: SECRET,
      store,
      ios: { teamId: TEAM, bundleId: 'com.example.other', rootCertificate: apple.rootPem, allowDevelopment: true },
    });
    next = await challengeOf(otherApp);
    await expect(
      otherApp.assertIos({ keyId: device.keyId, challenge: next, assertion: await device.assert(next) }),
    ).rejects.toMatchObject({ code: 'unknown_key' });
  });

  it('keeps the counter when the same attestation is submitted twice', async () => {
    // Reusing challenges, which oneTimeChallenges would refuse first, to reach the counter check.
    const { appCheck } = setup({ oneTimeChallenges: false });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const attestation = await device.attest(challenge);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation });

    const next = await challengeOf(appCheck);
    const assertion = await device.assert(next);
    await appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion });
    // Re-submitting the attestation must not reset the counter and re-open the replay.
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation });
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion })).rejects.toMatchObject({
      code: 'assertion_rejected',
    });
  });

  it('counts a stored record without a counter from 0, and still refuses replays', async () => {
    const { appCheck, store } = setup({ oneTimeChallenges: false });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const { deviceId } = await appCheck.verifyToken(token);
    const { c: _counter, ...record } = JSON.parse((await store.get(deviceId))!);
    await store.put(deviceId, JSON.stringify(record));

    const next = await challengeOf(appCheck);
    const assertion = await device.assert(next);
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion })).resolves.toBeDefined();
    await expect(appCheck.assertIos({ keyId: device.keyId, challenge: next, assertion })).rejects.toMatchObject({
      code: 'assertion_rejected',
      message: expect.stringContaining('counter'),
    });
  });

  it('makes verifyAssertion callers say how replays are refused', async () => {
    const { appCheck, store } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const { pk } = JSON.parse((await store.get((await appCheck.verifyToken(token)).deviceId))!);
    const input = {
      assertion: base64Decode(await device.assert('client data')),
      clientDataHash: await sha256(utf8('client data')),
      publicKey: base64Decode(pk),
      appId: APP_ID,
    };
    for (const previousCounter of [undefined, -1, 1.5, '0']) {
      await expect(verifyAssertion({ ...input, previousCounter } as never)).rejects.toMatchObject({ code: 'misconfigured' });
    }
    const { counter } = await verifyAssertion({ ...input, previousCounter: 0 });
    await expect(verifyAssertion({ ...input, previousCounter: counter })).rejects.toThrow(/counter did not increase/);
    await expect(verifyAssertion({ ...input, previousCounter: null })).resolves.toMatchObject({ counter });
  });

  it('reads the key record again before storing the counter', async () => {
    const memory = new MemoryStore();
    // Runs between the record's first read and the read just before the write.
    let meanwhile: ((key: string) => Promise<void>) | undefined;
    let reads = 0;
    const store: AppCheckStore = {
      get: async (key) => {
        if (meanwhile && key.startsWith('ios:') && ++reads === 2) await meanwhile(key);
        return memory.get(key);
      },
      put: (key, value, options) => memory.put(key, value, options),
      delete: (key) => memory.delete(key),
      add: (key, value, options) => memory.add(key, value, options),
    };
    const { appCheck } = setup({ store });
    const device = await apple.createDevice(APP_ID);
    let challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const { deviceId } = await appCheck.verifyToken(token);

    // A refresh that stored a higher counter meanwhile: the counter does not move back.
    meanwhile = async (key) => {
      const record = JSON.parse((await memory.get(key))!);
      await memory.put(key, JSON.stringify({ ...record, c: 1000 }));
    };
    challenge = await challengeOf(appCheck);
    await appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) });
    expect(JSON.parse((await memory.get(deviceId))!).c).toBe(1000);

    // A key deleted meanwhile, to revoke it, stays deleted.
    meanwhile = undefined;
    const revoked = await apple.createDevice(APP_ID);
    challenge = await challengeOf(appCheck);
    const attested = await appCheck.attestIos({ keyId: revoked.keyId, challenge, attestation: await revoked.attest(challenge) });
    const revokedId = (await appCheck.verifyToken(attested.token)).deviceId;
    reads = 0;
    meanwhile = (key) => memory.delete(key);
    challenge = await challengeOf(appCheck);
    await expect(appCheck.assertIos({ keyId: revoked.keyId, challenge, assertion: await revoked.assert(challenge) })).rejects.toMatchObject({
      code: 'unknown_key',
    });
    expect(await memory.get(revokedId)).toBeNull();
  });

  it('forgets idle keys after keyTtlSeconds and slides the expiry on use', async () => {
    const { appCheck, advance } = setup({}, { keyTtlSeconds: 1000 });
    const device = await apple.createDevice(APP_ID);
    let challenge = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    advance(800);
    challenge = await challengeOf(appCheck);
    await appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) });
    advance(800); // 1600s after attestation, 800s after last use
    challenge = await challengeOf(appCheck);
    await appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) });
    advance(1001);
    challenge = await challengeOf(appCheck);
    await expect(
      appCheck.assertIos({ keyId: device.keyId, challenge, assertion: await device.assert(challenge) }),
    ).rejects.toMatchObject({ code: 'unknown_key' });
  });
});

describe('challenges', () => {
  it('expire', async () => {
    const { appCheck, advance } = setup({ challengeTtlSeconds: 120 });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const attestation = await device.attest(challenge);
    advance(121);
    await expect(appCheck.attestIos({ keyId: device.keyId, challenge, attestation })).rejects.toMatchObject({
      code: 'invalid_challenge',
      message: expect.stringContaining('expired'),
    });
  });

  it('must come from this server', async () => {
    const { appCheck } = setup();
    const other = createAppCheck({ secret: 'another-secret-another-secret-another-00' });
    const device = await apple.createDevice(APP_ID);
    const forged = (await other.createChallenge()).challenge;
    for (const challenge of [forged, 'made-up', '', 'a.b.c', `${'x'.repeat(200)}`]) {
      await expect(
        appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
      ).rejects.toMatchObject({ code: expect.stringMatching(/invalid_challenge|invalid_request/) });
    }
  });

  it('cannot have their expiry extended', async () => {
    const { appCheck, advance } = setup({ challengeTtlSeconds: 60 });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const [, random, mac] = challenge.split('.');
    const extended = `${(Math.floor(Date.now() / 1000) + 99_999).toString(36)}.${random}.${mac}`;
    advance(61);
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge: extended, attestation: await device.attest(extended) }),
    ).rejects.toMatchObject({ code: 'invalid_challenge' });
  });

  it('are single-use by default when there is a store', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const attestation = await device.attest(challenge);
    await appCheck.attestIos({ keyId: device.keyId, challenge, attestation });
    await expect(appCheck.attestIos({ keyId: device.keyId, challenge, attestation })).rejects.toMatchObject({
      code: 'invalid_challenge',
      message: expect.stringContaining('already used'),
    });

    // Turned off, a challenge works until it expires.
    const reusable = setup({ oneTimeChallenges: false }).appCheck;
    const again = await challengeOf(reusable);
    const other = await apple.createDevice(APP_ID);
    const otherAttestation = await other.attest(again);
    await reusable.attestIos({ keyId: other.keyId, challenge: again, attestation: otherAttestation });
    await expect(reusable.attestIos({ keyId: other.keyId, challenge: again, attestation: otherAttestation })).resolves.toBeDefined();
  });

  it('are used once even by concurrent requests', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const first = await challengeOf(appCheck);
    await appCheck.attestIos({ keyId: device.keyId, challenge: first, attestation: await device.attest(first) });
    const challenge = await challengeOf(appCheck);
    const assertion = await device.assert(challenge);
    const results = await Promise.allSettled(
      [1, 2, 3].map(() => appCheck.assertIos({ keyId: device.keyId, challenge, assertion })),
    );
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
  });

  it('let only one of several concurrent requests store anything', async () => {
    const { appCheck, store } = setup();
    const devices = [await apple.createDevice(APP_ID), await apple.createDevice(APP_ID)];
    const challenge = await challengeOf(appCheck);
    const results = await Promise.allSettled(
      devices.map(async (device) => appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) })),
    );
    expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
    const loser = devices[results.findIndex((result) => result.status === 'rejected')];
    expect(results.find((result) => result.status === 'rejected')).toMatchObject({ reason: { code: 'invalid_challenge' } });
    expect(await store.get(`ios:${Buffer.from(loser.keyId, 'base64').toString('base64url')}`)).toBeNull();
    const next = await challengeOf(appCheck);
    await expect(
      appCheck.assertIos({ keyId: loser.keyId, challenge: next, assertion: await loser.assert(next) }),
    ).rejects.toMatchObject({ code: 'unknown_key' });
  });

  it('survive a failed attempt so the client can retry', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    await expect(appCheck.attestIos({ keyId: device.keyId, challenge, attestation: 'AAAA' })).rejects.toMatchObject({
      code: 'attestation_rejected',
    });
    await expect(
      appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) }),
    ).resolves.toBeDefined();
  });
});

describe('tokens', () => {
  it('expire', async () => {
    const { appCheck, advance } = setup({ tokenTtlSeconds: 600 });
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    advance(599);
    await expect(appCheck.verifyToken(token)).resolves.toBeDefined();
    advance(2);
    await expect(appCheck.verifyToken(token)).rejects.toMatchObject({ code: 'token_expired', status: 401 });
  });

  it('reject tampering, foreign secrets, alg confusion and garbage', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const [header, payload, signature] = token.split('.');

    const b64 = (value: unknown) => btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
    const cases: Array<[string | undefined | null, string]> = [
      [undefined, 'token_missing'],
      [null, 'token_missing'],
      ['', 'token_missing'],
      ['garbage', 'token_invalid'],
      ['a.b.c', 'token_invalid'],
      [`${header}.${b64({ ...claims, exp: claims.exp + 99_999 })}.${signature}`, 'token_invalid'],
      [`${b64({ alg: 'none', typ: 'JWT' })}.${payload}.`, 'token_invalid'],
      [`${b64({ alg: 'none', typ: 'JWT' })}.${payload}.${signature}`, 'token_invalid'],
      [`${header}.${payload}.${signature.slice(0, -2)}AA`, 'token_invalid'],
      ['x'.repeat(5000), 'token_invalid'],
    ];
    for (const [candidate, code] of cases) {
      await expect(appCheck.verifyToken(candidate)).rejects.toMatchObject({ code });
    }

    const stranger = createAppCheck({ secret: 'another-secret-another-secret-another-00' });
    await expect(stranger.verifyToken(token)).rejects.toMatchObject({ code: 'token_invalid' });
  });

  it('have exactly one accepted spelling', async () => {
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    await expect(appCheck.verifyToken(token)).resolves.toBeDefined();
    const [header, payload, signature] = token.split('.');
    const standard = (part: string) => part.replace(/-/g, '+').replace(/_/g, '/');
    const variants = [
      `${header}.${payload}.${signature}=`,
      `${header}.${payload}.${standard(signature)}${standard(signature) === signature ? '=' : ''}`,
      `${header}.${payload}. ${signature}`,
      // 32 bytes leave 2 unused bits in the last character; setting one decodes to the same bytes under atob.
      `${header}.${payload}.${signature.slice(0, -1)}${ALPHABET[ALPHABET.indexOf(signature.at(-1)!) | 1]}`,
    ];
    for (const variant of variants) {
      await expect(appCheck.verifyToken(variant)).rejects.toMatchObject({ code: 'token_invalid' });
    }
  });

  it('can be verified by a service that only shares the secret', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });
    const downstream = createAppCheck({ secret: SECRET });
    await expect(downstream.verifyToken(token)).resolves.toMatchObject({ platform: 'ios', appId: APP_ID });
  });

  it('survive secret rotation', async () => {
    const { appCheck } = setup();
    const device = await apple.createDevice(APP_ID);
    const challenge = await challengeOf(appCheck);
    const { token } = await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) });

    const NEW = 'new-secret-new-secret-new-secret-new-000';
    const rotated = createAppCheck({
      secret: [NEW, SECRET],
      store: new MemoryStore(),
      ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: apple.rootPem },
    });
    // Tokens signed with the old secret stay valid...
    await expect(rotated.verifyToken(token)).resolves.toBeDefined();
    // ...while new ones are signed with the new secret only.
    const other = await apple.createDevice(APP_ID);
    const fresh = (await rotated.createChallenge()).challenge;
    const issued = await rotated.attestIos({ keyId: other.keyId, challenge: fresh, attestation: await other.attest(fresh) });
    await expect(createAppCheck({ secret: NEW }).verifyToken(issued.token)).resolves.toBeDefined();
    await expect(createAppCheck({ secret: SECRET }).verifyToken(issued.token)).rejects.toMatchObject({ code: 'token_invalid' });
  });
});

describe('configuration', () => {
  it('is validated up front', () => {
    expect(() => createAppCheck({ secret: 'short' })).toThrow(/at least 32/);
    expect(() => createAppCheck({ secret: '' })).toThrow(/secret is required/);
    expect(() => createAppCheck({ secret: SECRET, ios: { teamId: TEAM, bundleId: BUNDLE } })).toThrow(/store/);
    expect(() => createAppCheck({ secret: SECRET, oneTimeChallenges: true })).toThrow(/store/);
    // A store left null is no store, not a request for one-time challenges.
    expect(() => createAppCheck({ secret: SECRET, store: null as never })).not.toThrow();
    expect(() => setup({}, { checkAttestation: 'yes' as never })).toThrow(/ios.checkAttestation must be a function/);
    expect(() =>
      createAppCheck({ secret: SECRET, store: new MemoryStore(), ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: 'nope' } }),
    ).toThrow(/rootCertificate/);
    for (const categories of [4, [], ['4'], [1.5], [-1]]) {
      expect(() => setup({}, { allowedValidationCategories: categories as never })).toThrow(
        expect.objectContaining({ code: 'misconfigured', message: expect.stringContaining('allowedValidationCategories') }),
      );
    }
    expect(() => setup({}, { allowedValidationCategories: [2, 4] })).not.toThrow();
  });

  it('requires whole seconds for durations', () => {
    expect(() => setup({ challengeTtlSeconds: 299.5 })).toThrow(/whole number of seconds/);
    expect(() => setup({ tokenTtlSeconds: 0.5 })).toThrow(/whole number of seconds/);
  });

  it('rejects values that would silently turn every device away', () => {
    const ios = (teamId: string) => () =>
      createAppCheck({ secret: SECRET, store: new MemoryStore(), ios: { teamId, bundleId: BUNDLE, rootCertificate: apple.rootPem } });
    expect(ios('com.example.app')).toThrow(/teamId/);
    expect(ios('abcde12345')).toThrow(/teamId/);
    expect(ios(TEAM)).not.toThrow();

    for (const option of ['tokenTtlSeconds', 'challengeTtlSeconds', 'proofMaxAgeSeconds'] as const) {
      for (const value of [0, -5, Number.NaN, Number.POSITIVE_INFINITY, '3600' as unknown as number]) {
        expect(() => createAppCheck({ secret: SECRET, [option]: value })).toThrow(new RegExp(option));
      }
    }
    expect(() => createAppCheck({ secret: SECRET, clockSkewSeconds: -1 })).toThrow(/clockSkewSeconds/);
    expect(() => createAppCheck({ secret: SECRET, clockSkewSeconds: 0 })).not.toThrow();
    expect(() =>
      createAppCheck({
        secret: SECRET,
        store: new MemoryStore(),
        ios: { teamId: TEAM, bundleId: BUNDLE, rootCertificate: apple.rootPem, keyTtlSeconds: 0 },
      }),
    ).toThrow(/keyTtlSeconds/);
  });

  it('reports platforms that are not configured', async () => {
    const tokenOnly = createAppCheck({ secret: SECRET });
    const { challenge } = await tokenOnly.createChallenge();
    await expect(tokenOnly.attestIos({ keyId: 'AAAA', challenge, attestation: 'AAAA' })).rejects.toMatchObject({
      code: 'platform_not_configured',
    });
    await expect(tokenOnly.attestAndroidKeyAttestation({ challenge, certificateChain: ['AAAA', 'AAAA'], signature: 'AAAA' })).rejects.toMatchObject({
      code: 'platform_not_configured',
    });
  });
});
