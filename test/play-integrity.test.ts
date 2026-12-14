import { createHash, generateKeyPairSync, verify as nodeVerify } from 'node:crypto';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import {
  MemoryStore,
  createAppCheck,
  evaluateIntegrityVerdict,
  playIntegrityRequestHash,
  type AppCheck,
  type AppCheckConfig,
  type AndroidConfig,
  type AppCheckEvent,
  type IntegrityVerdict,
  type PlayIntegrityConfig,
} from '../src/index';
import { base64Decode, base64UrlEncode, utf8 } from '../src/util/bytes';
import {
  createDeviceKey,
  createFakeKeystore,
  createFakePlayIntegrity,
  makeProof,
  type FakeDeviceKey,
  type FakeKeyOptions,
  type FakeKeystore,
  type FakePlayIntegrity,
} from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const PACKAGE = 'com.example.app';
const DIGEST = new Uint8Array(32).fill(7);

let play: FakePlayIntegrity;
let keystore: FakeKeystore;
let clock = Date.now();
let events: AppCheckEvent[] = [];

beforeAll(async () => {
  play = await createFakePlayIntegrity();
  keystore = await createFakeKeystore();
});

/** `integrity: null` leaves Play Integrity off. */
function build(
  integrity: Partial<PlayIntegrityConfig> | null = {},
  overrides: Omit<Partial<AppCheckConfig>, 'android'> & { android?: Partial<AndroidConfig> } = {},
): AppCheck {
  const { android, ...rest } = overrides;
  return createAppCheck({
    secret: SECRET,
    store: new MemoryStore(() => clock),
    exposeErrorDetails: true,
    now: () => clock,
    onEvent: (event) => void events.push(event),
    // Most tests send variations of one attestation; challenge reuse is covered on its own.
    oneTimeChallenges: false,
    ...rest,
    android: {
      packageName: PACKAGE,
      certificateSha256Digests: ['07'.repeat(32)],
      // `null`: the server takes hardware key attestation instead.
      playIntegrity: integrity === null ? undefined : { responseKeys: play.responseKeys, ...integrity },
      keyAttestation: integrity === null ? { rootCertificates: [keystore.rootPem], revocationList: false } : undefined,
      ...android,
    },
  });
}

/** A verdict as Google issues it for a genuine app on a certified device. */
function verdict(requestHash: string, overrides: Partial<IntegrityVerdict> = {}): IntegrityVerdict {
  return {
    requestDetails: { requestPackageName: PACKAGE, nonce: requestHash, timestampMillis: String(clock - 1000) },
    appIntegrity: {
      appRecognitionVerdict: 'PLAY_RECOGNIZED',
      packageName: PACKAGE,
      certificateSha256Digest: [base64UrlEncode(DIGEST)],
      versionCode: '42',
    },
    deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY', 'MEETS_DEVICE_INTEGRITY'] },
    accountDetails: { appLicensingVerdict: 'LICENSED' },
    ...overrides,
  };
}

/** What the reference Android client does: new key, verdict bound to challenge and key, signature over the challenge. */
async function attest(
  service: AppCheck,
  options: {
    key?: FakeDeviceKey;
    edit?: (hash: string, challenge: string) => IntegrityVerdict | Promise<IntegrityVerdict>;
    token?: (payload: IntegrityVerdict) => Promise<string>;
    packageName?: string;
  } = {},
) {
  const key = options.key ?? (await createDeviceKey());
  const { challenge } = await service.createChallenge();
  const hash = await playIntegrityRequestHash(challenge, key.spki);
  const payload = options.edit ? await options.edit(hash, challenge) : verdict(hash);
  const integrityToken = await (options.token ?? play.token)(payload);
  const input = { challenge, integrityToken, publicKey: key.publicKey, signature: await key.sign(challenge), packageName: options.packageName };
  return { key, challenge, input, result: service.attestAndroidPlayIntegrity(input) };
}

/** The same key with its point compressed (33 bytes), which Java never produces but a caller may send. */
function compressed(key: FakeDeviceKey): FakeDeviceKey {
  const point = key.spki.subarray(key.spki.length - 65);
  const header = Uint8Array.from(Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex'));
  const spki = new Uint8Array([...header, 2 + (point[64] & 1), ...point.subarray(1, 33)]);
  return { spki, publicKey: Buffer.from(spki).toString('base64'), sign: key.sign };
}

async function refresh(service: AppCheck, key: FakeDeviceKey, keyId: string) {
  const { challenge } = await service.createChallenge();
  return service.assertAndroid({ keyId, challenge, signature: await key.sign(challenge) });
}

describe('Play Integrity request hash', () => {
  it('is SHA-256 over the context line, the challenge and the SubjectPublicKeyInfo, base64url', async () => {
    const key = await createDeviceKey();
    const expected = createHash('sha256')
      .update('app-check:play-integrity:v1\nCHALLENGE\n')
      .update(key.spki)
      .digest('base64url');
    expect(await playIntegrityRequestHash('CHALLENGE', key.spki)).toBe(expected);
    expect(expected).toHaveLength(43); // within the 16 to 500 characters Play accepts as a nonce
  });
});

describe('evaluateIntegrityVerdict', () => {
  it('refuses unevaluated apps and checks the signing certificate whatever the policy lists', async () => {
    const hash = await playIntegrityRequestHash('challenge', (await createDeviceKey()).spki);
    const policy = {
      packageNames: [PACKAGE],
      requestHash: hash,
      certificateDigests: [DIGEST],
      appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION', 'UNEVALUATED'] as const,
      deviceIntegrity: ['MEETS_DEVICE_INTEGRITY'] as const,
      requireLicensed: false,
      allowTestResponses: false,
      nowMs: clock,
      maxAgeMs: 300_000,
      clockSkewMs: 60_000,
    };
    const evaluate = (value: IntegrityVerdict) =>
      evaluateIntegrityVerdict(value, { ...policy, appRecognition: [...policy.appRecognition], deviceIntegrity: [...policy.deviceIntegrity] });
    expect(evaluate(verdict(hash))).toBeUndefined();
    // A repackaged app keeps its package name; only the signing certificate tells it apart.
    expect(evaluate(verdict(hash, { appIntegrity: { appRecognitionVerdict: 'UNEVALUATED' } }))).toMatch(/UNEVALUATED is not accepted/);
    expect(evaluate(verdict(hash, { appIntegrity: undefined }))).toMatch(/UNEVALUATED is not accepted/);
    const unrecognized = { ...verdict(hash).appIntegrity, appRecognitionVerdict: 'UNRECOGNIZED_VERSION' as const };
    expect(evaluate(verdict(hash, { appIntegrity: unrecognized }))).toBeUndefined();
    expect(evaluate(verdict(hash, { appIntegrity: { ...unrecognized, certificateSha256Digest: [base64UrlEncode(new Uint8Array(32))] } }))).toMatch(
      /signing certificate/,
    );
  });
});

describe('Play Integrity, decoded locally', () => {
  it('refuses a compressed device key, and sends a key registered with one back to attest', async () => {
    const store = new MemoryStore(() => clock);
    const service = build({}, { store });
    const key = await createDeviceKey();
    // Tokens carry the key as it is, and request proofs could never be checked against a compressed one.
    await expect((await attest(service, { key: compressed(key) })).result).rejects.toMatchObject({
      code: 'invalid_request',
      status: 400,
      message: expect.stringContaining('uncompressed'),
    });

    // A record stored with such a key, by a version that accepted them.
    const { keyId } = await (await attest(service, { key })).result;
    const record = JSON.parse((await store.get(`android:${keyId}`))!);
    await store.put(`android:${keyId}`, JSON.stringify({ ...record, pk: base64UrlEncode(compressed(key).spki) }));
    await expect(refresh(service, key, keyId!)).rejects.toMatchObject({ code: 'reattestation_required', status: 401 });
  });

  it('registers the device key, binds the token to it and refreshes with signatures', async () => {
    events = [];
    const service = build();
    const { key, result } = await attest(service);
    const exchange = await result;
    expect(exchange.keyId).toBe(base64UrlEncode(createHash('sha256').update(key.spki).digest()));

    const token = await service.verifyToken(exchange.token);
    expect(token).toMatchObject({ platform: 'android', appId: PACKAGE, deviceId: `android:${exchange.keyId}`, debug: false });
    const request = { host: 'api.example.com', method: 'POST', path: '/api/orders', body: '{"item":1}', authorization: null };
    await service.verifyProof(token, { proof: await makeProof(key.sign, request), ...request, body: utf8(request.body) });
    // Another key cannot sign for this token.
    const other = await createDeviceKey();
    await expect(
      service.verifyProof(token, { proof: await makeProof(other.sign, request), ...request, body: utf8(request.body) }),
    ).rejects.toMatchObject({ code: 'proof_invalid' });

    const refreshed = await refresh(service, key, exchange.keyId!);
    expect((await service.verifyToken(refreshed.token)).deviceId).toBe(`android:${exchange.keyId}`);
    expect(events.map((event) => [event.route, event.ok])).toEqual([
      ['android/play-integrity', true],
      ['android/assert', true],
    ]);
  });

  it('uses each challenge once by default', async () => {
    const service = build({}, { oneTimeChallenges: undefined });
    const { input, result } = await attest(service);
    await expect(result).resolves.toBeDefined();
    await expect(service.attestAndroidPlayIntegrity(input)).rejects.toMatchObject({ code: 'invalid_challenge' });
  });

  it('works through the HTTP routes', async () => {
    const service = build();
    const { input } = await attest(service);
    const response = await service.handle('android/play-integrity', input);
    expect(response).toMatchObject({ status: 200, body: { token: expect.any(String), keyId: expect.any(String) } });
    const missing = await service.handle('android/play-integrity', { ...input, integrityToken: undefined });
    expect(missing).toMatchObject({ status: 400, body: { error: { code: 'invalid_request' } } });
  });

  it('accepts standard requests, whose verdict carries a requestHash', async () => {
    const service = build();
    const { result } = await attest(service, {
      edit: (hash) => verdict(hash, { requestDetails: { requestPackageName: PACKAGE, requestHash: hash, timestampMillis: clock } }),
    });
    await expect(result).resolves.toMatchObject({ keyId: expect.any(String) });
  });

  it('rejects verdicts bound to another key or challenge, or not signed by the caller', async () => {
    const service = build();
    const other = await createDeviceKey();
    const cases: Array<[string, Parameters<typeof attest>[1]]> = [
      ['another key', { edit: async (_hash, challenge) => verdict(await playIntegrityRequestHash(challenge, other.spki)) }],
      ['another challenge', { key: other, edit: async () => verdict(await playIntegrityRequestHash((await service.createChallenge()).challenge, other.spki)) }],
      ['no binding', { edit: (hash) => verdict(hash, { requestDetails: { requestPackageName: PACKAGE, timestampMillis: clock } }) }],
    ];
    for (const [name, options] of cases) {
      const { result } = await attest(service, options);
      await expect(result, name).rejects.toMatchObject({ code: 'attestation_rejected' });
    }

    // The verdict names the key, but the caller cannot sign with it.
    const { input } = await attest(service);
    const stranger = await createDeviceKey();
    await expect(
      service.attestAndroidPlayIntegrity({ ...input, signature: await stranger.sign(input.challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: 'signature does not match publicKey' });
    // And it cannot be moved to another key.
    await expect(
      service.attestAndroidPlayIntegrity({ ...input, publicKey: stranger.publicKey, signature: await stranger.sign(input.challenge) }),
    ).rejects.toMatchObject({ code: 'attestation_rejected', message: expect.stringContaining('another challenge or device key') });
    await expect(service.attestAndroidPlayIntegrity({ ...input, publicKey: 'AAAA' })).rejects.toMatchObject({
      code: 'invalid_request',
    });
  });

  it('applies the verdict policy', async () => {
    const service = build();
    const reject: Array<[string, (hash: string) => IntegrityVerdict]> = [
      ['basic integrity only', (hash) => verdict(hash, { deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY'] } })],
      ['no device labels', (hash) => verdict(hash, { deviceIntegrity: {} })],
      [
        'unrecognized version',
        (hash) => verdict(hash, { appIntegrity: { ...verdict(hash).appIntegrity, appRecognitionVerdict: 'UNRECOGNIZED_VERSION' } }),
      ],
      ['unevaluated app', (hash) => verdict(hash, { appIntegrity: { appRecognitionVerdict: 'UNEVALUATED' } })],
      [
        'repackaged',
        (hash) => verdict(hash, { appIntegrity: { ...verdict(hash).appIntegrity, certificateSha256Digest: [base64UrlEncode(new Uint8Array(32))] } }),
      ],
      ['other package', (hash) => verdict(hash, { requestDetails: { ...verdict(hash).requestDetails, requestPackageName: 'com.evil' } })],
      [
        'appIntegrity of another package',
        (hash) => verdict(hash, { appIntegrity: { ...verdict(hash).appIntegrity, packageName: 'com.evil' } }),
      ],
      ['stale', (hash) => verdict(hash, { requestDetails: { ...verdict(hash).requestDetails, timestampMillis: String(clock - 400_000) } })],
      ['future', (hash) => verdict(hash, { requestDetails: { ...verdict(hash).requestDetails, timestampMillis: String(clock + 120_000) } })],
      ['test response', (hash) => verdict(hash, { testingDetails: { isTestingResponse: true } })],
    ];
    for (const [name, edit] of reject) {
      const { result } = await attest(service, { edit });
      await expect(result, name).rejects.toMatchObject({ code: 'attestation_rejected' });
    }

    const lenient = build({
      appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'],
      deviceIntegrity: ['MEETS_BASIC_INTEGRITY'],
      allowTestResponses: true,
    });
    for (const [name, edit] of [reject[0], reject[2], reject[9]]) {
      const { result } = await attest(lenient, { edit });
      await expect(result, name).resolves.toBeDefined();
    }

    const strict = build({ deviceIntegrity: ['MEETS_STRONG_INTEGRITY'], requireLicensed: true, playProtect: ['NO_ISSUES'] });
    const strong = (hash: string, extra: Partial<IntegrityVerdict> = {}) =>
      verdict(hash, {
        deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY', 'MEETS_DEVICE_INTEGRITY', 'MEETS_STRONG_INTEGRITY'] },
        environmentDetails: { playProtectVerdict: 'NO_ISSUES' },
        ...extra,
      });
    await expect((await attest(strict, { edit: (hash) => strong(hash) })).result).resolves.toBeDefined();
    await expect((await attest(strict)).result).rejects.toMatchObject({ code: 'attestation_rejected' });
    await expect(
      (await attest(strict, { edit: (hash) => strong(hash, { accountDetails: { appLicensingVerdict: 'UNLICENSED' } }) })).result,
    ).rejects.toMatchObject({ message: 'app licensing verdict UNLICENSED is not accepted' });
    await expect(
      (await attest(strict, { edit: (hash) => strong(hash, { environmentDetails: { playProtectVerdict: 'HIGH_RISK' } }) })).result,
    ).rejects.toMatchObject({ message: 'Play Protect verdict HIGH_RISK is not accepted' });
    await expect((await attest(strict, { edit: (hash) => strong(hash, { environmentDetails: {} }) })).result).rejects.toMatchObject({
      message: expect.stringContaining('no Play Protect verdict'),
    });
  });

  it('runs checkVerdict, where false and throwing both reject', async () => {
    const seen: string[] = [];
    const service = build({
      checkVerdict: (payload, context) => {
        seen.push(context.packageName);
        if (payload.appIntegrity?.versionCode === '1') throw new Error('version too old');
        return payload.appIntegrity?.versionCode !== '2';
      },
    });
    const version = (code: string) => (hash: string) => verdict(hash, { appIntegrity: { ...verdict(hash).appIntegrity, versionCode: code } });
    await expect((await attest(service, { edit: version('1') })).result).rejects.toMatchObject({
      code: 'attestation_rejected',
      message: 'verdict rejected by checkVerdict: version too old',
    });
    await expect((await attest(service, { edit: version('2') })).result).rejects.toMatchObject({ code: 'attestation_rejected' });
    await expect((await attest(service, { edit: version('3') })).result).resolves.toBeDefined();
    expect(seen).toEqual([PACKAGE, PACKAGE, PACKAGE]);
  });

  it('rejects tokens that do not decrypt or verify with the configured keys', async () => {
    const service = build();
    const foreign = await createFakePlayIntegrity();
    await expect((await attest(service, { token: foreign.token })).result).rejects.toMatchObject({
      code: 'attestation_rejected',
      message: expect.stringContaining('could not be decrypted'),
    });

    const { input } = await attest(service);
    const parts = input.integrityToken.split('.');
    const flipped = [...base64Decode(parts[3])];
    flipped[0] ^= 1;
    for (const integrityToken of [
      [parts[0], parts[1], parts[2], base64UrlEncode(Uint8Array.from(flipped)), parts[4]].join('.'),
      parts.slice(0, 4).join('.'),
      'not a token',
    ]) {
      await expect(service.attestAndroidPlayIntegrity({ ...input, integrityToken })).rejects.toMatchObject({
        code: 'attestation_rejected',
      });
    }

    // The same bytes split elsewhere: A256GCM has a 96-bit IV and a 128-bit tag, nothing else.
    const sealed = [...base64Decode(parts[3]), ...base64Decode(parts[4])];
    const split = (at: number) => [Uint8Array.from(sealed.slice(0, at)), Uint8Array.from(sealed.slice(at))].map(base64UrlEncode);
    expect(split(sealed.length - 16)).toEqual([parts[3], parts[4]]);
    for (const at of [sealed.length - 12, sealed.length - 17]) {
      const integrityToken = [parts[0], parts[1], parts[2], ...split(at)].join('.');
      await expect(service.attestAndroidPlayIntegrity({ ...input, integrityToken })).rejects.toMatchObject({ code: 'attestation_rejected' });
    }

    // Corrupted tokens: never accepted, never an internal error.
    let seed = 7;
    const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
    for (let round = 0; round < 300; round++) {
      const chars = [...input.integrityToken];
      const at = Math.floor(random() * chars.length);
      chars[at] = 'ABCxyz019-_.'[Math.floor(random() * 12)];
      const outcome = await service.attestAndroidPlayIntegrity({ ...input, integrityToken: chars.join('') }).catch((error) => error);
      if (chars.join('') === input.integrityToken) continue;
      expect(['attestation_rejected', 'invalid_challenge']).toContain(outcome.code);
    }

    // Right encryption, signed by someone other than Google.
    const signedElsewhere = await createFakePlayIntegrity();
    const mixed = build({
      responseKeys: { decryptionKey: play.responseKeys.decryptionKey, verificationKey: signedElsewhere.responseKeys.verificationKey },
    });
    await expect((await attest(mixed)).result).rejects.toMatchObject({ message: expect.stringContaining('signature does not verify') });
  });
});

describe('Play Integrity with hardwareKey', () => {
  const hardwareKey = (options: NonNullable<PlayIntegrityConfig['hardwareKey']> = {}) => ({
    hardwareKey: { rootCertificates: [keystore.rootPem], revocationList: false as const, ...options },
  });

  /** The reference client with `attestKey`: the device key is generated with the challenge as attestation challenge. */
  async function attestWithChain(service: AppCheck, keyOptions: Partial<FakeKeyOptions> = {}, from: FakeKeystore = keystore) {
    const { challenge } = await service.createChallenge();
    const key = await from.createKey({ challenge, signatureDigest: DIGEST, ...keyOptions });
    const integrityToken = await play.token(verdict(await playIntegrityRequestHash(challenge, key.spki)));
    const input = { challenge, integrityToken, publicKey: key.publicKey, signature: await key.sign(challenge), certificateChain: key.chain };
    return { key, challenge, input };
  }

  it('registers a key certified by the secure hardware, and refreshes it', async () => {
    events = [];
    const service = build(hardwareKey());
    const { key, input } = await attestWithChain(service);
    const exchange = await service.attestAndroidPlayIntegrity(input);
    expect(exchange.keyId).toBe(base64UrlEncode(createHash('sha256').update(key.spki).digest()));
    await expect(refresh(service, key, exchange.keyId!)).resolves.toBeDefined();
    expect(await service.handle('android/play-integrity', (await attestWithChain(service)).input)).toMatchObject({ status: 200 });
  });

  it('requires the chain, for the same key, the challenge and hardware', async () => {
    const service = build(hardwareKey());
    const { input } = await attestWithChain(service);
    const { certificateChain, ...withoutChain } = input;
    await expect(service.attestAndroidPlayIntegrity(withoutChain)).rejects.toMatchObject({ code: 'invalid_request' });
    expect(await service.handle('android/play-integrity', withoutChain)).toMatchObject({ status: 400 });

    // Some other key's chain, presented with the key the verdict is bound to.
    const other = await keystore.createKey({ challenge: input.challenge, signatureDigest: DIGEST });
    await expect(service.attestAndroidPlayIntegrity({ ...input, certificateChain: other.chain })).rejects.toMatchObject({
      code: 'attestation_rejected',
      message: expect.stringContaining('different key'),
    });

    for (const [options, reason] of [
      [{ challenge: 'another challenge' }, 'challenge does not match'],
      [{ securityLevel: 0 }, 'not hardware-backed'],
      [{ origin: 2 }, 'not generated in secure hardware'],
    ] as const) {
      const attempt = await attestWithChain(service, options);
      await expect(service.attestAndroidPlayIntegrity(attempt.input)).rejects.toMatchObject({
        code: 'attestation_rejected',
        message: expect.stringContaining(reason),
      });
    }
    await expect(service.attestAndroidPlayIntegrity({ ...input, certificateChain: certificateChain.slice(1) })).rejects.toMatchObject({
      code: 'attestation_rejected',
    });
  });

  it('can require StrongBox and Remote Key Provisioning', async () => {
    const strongBox = build(hardwareKey({ requireStrongBox: true }));
    await expect(strongBox.attestAndroidPlayIntegrity((await attestWithChain(strongBox)).input)).rejects.toMatchObject({
      message: expect.stringContaining('not in StrongBox'),
    });
    const factory = await createFakeKeystore({ provisioning: 'factory' });
    const rkpOnly = build({ hardwareKey: { rootCertificates: [factory.rootPem, keystore.rootPem], revocationList: false, requireRemoteProvisioning: true } });
    await expect(rkpOnly.attestAndroidPlayIntegrity((await attestWithChain(rkpOnly, {}, factory)).input)).rejects.toMatchObject({
      message: expect.stringContaining('only RKP'),
    });
    await expect(rkpOnly.attestAndroidPlayIntegrity((await attestWithChain(rkpOnly)).input)).resolves.toBeDefined();
  });

  it('uses the challenge once a chain passes, not before', async () => {
    const service = build(hardwareKey(), { oneTimeChallenges: undefined });
    const { key, input } = await attestWithChain(service);
    const other = await keystore.createKey({ challenge: input.challenge, signatureDigest: DIGEST });
    await expect(service.attestAndroidPlayIntegrity({ ...input, certificateChain: other.chain })).rejects.toMatchObject({
      code: 'attestation_rejected',
    });
    await expect(service.attestAndroidPlayIntegrity(input)).resolves.toBeDefined();
    await expect(service.attestAndroidPlayIntegrity(input)).rejects.toMatchObject({ code: 'invalid_challenge' });
    await expect(refresh(service, key, base64UrlEncode(createHash('sha256').update(key.spki).digest()))).resolves.toBeDefined();
  });

  it('needs the status list to register a key, but not to refresh one', async () => {
    const state = { fail: false };
    const fetcher = (async () =>
      state.fail
        ? new Response('unavailable', { status: 503 })
        : Response.json({ entries: {} }, { headers: { 'cache-control': 'public, max-age=86400' } })) as unknown as typeof fetch;
    const store = new MemoryStore(() => clock);
    const config = { hardwareKey: { rootCertificates: [keystore.rootPem], revocationList: { fetch: fetcher } }, reattestAfterSeconds: 30 * 86_400 };
    const service = build(config, { store });
    const { key, input } = await attestWithChain(service);
    const { keyId } = await service.attestAndroidPlayIntegrity(input);

    // Unreachable for four days: the old copy keeps refreshes going, and is reported after three.
    state.fail = true;
    const start = clock;
    clock += 4 * 86_400_000;
    try {
      events = [];
      await expect(refresh(service, key, keyId!)).resolves.toBeDefined();
      expect(events.at(-1)).toMatchObject({ ok: true, warning: expect.stringContaining('status list') });
      // A server that never had a copy cannot check a new chain.
      const cold = build(config);
      const attempt = await attestWithChain(cold);
      expect(await cold.handle('android/play-integrity', attempt.input)).toMatchObject({ status: 503 });
    } finally {
      clock = start;
    }
  });

  it('checks the device and app the chain reports, which a relayed verdict cannot change', async () => {
    const service = build(hardwareKey(), { android: { packageName: [PACKAGE, 'com.example.app.beta'] } });
    for (const [options, reason] of [
      [{ bootState: 2 }, 'verified boot state is unverified'],
      [{ deviceLocked: false }, 'bootloader is unlocked'],
      [{ bootState: 1 }, 'verified boot state is self-signed'],
      [{ packageName: 'com.evil.clone' }, 'different package'],
      [{ signatureDigest: new Uint8Array(32).fill(9) }, 'not signed with an accepted certificate'],
      // Another configured app made the key, while the verdict is about this one.
      [{ packageName: 'com.example.app.beta' }, 'different package than the verdict'],
    ] as const) {
      const attempt = await attestWithChain(service, options);
      await expect(service.attestAndroidPlayIntegrity(attempt.input)).rejects.toMatchObject({
        code: 'attestation_rejected',
        message: expect.stringContaining(reason),
      });
    }
    const relaxed = build(hardwareKey({ bootStates: ['verified', 'unverified'] }));
    await expect(relaxed.attestAndroidPlayIntegrity((await attestWithChain(relaxed, { bootState: 2, deviceLocked: false })).input)).resolves.toBeDefined();
    expect(() => build(hardwareKey({ bootStates: ['self-signed'] }))).toThrow(/selfSignedBootKeys/);
  });

  it('records StrongBox keys, and holds registered keys to a policy tightened later', async () => {
    const store = new MemoryStore(() => clock);
    const strongBoxKeystore = await createFakeKeystore({ chainSecurityLevel: 'StrongBox' });
    const roots = [keystore.rootPem, strongBoxKeystore.rootPem];
    const lenient = build({ hardwareKey: { rootCertificates: roots, revocationList: false } }, { store });
    const inStrongBox = await attestWithChain(lenient, { securityLevel: 2 }, strongBoxKeystore);
    const strongBoxId = (await lenient.attestAndroidPlayIntegrity(inStrongBox.input)).keyId!;
    expect(JSON.parse((await store.get(`android:${strongBoxId}`))!)).toMatchObject({ m: 'pi', hw: 1, sb: 1, rkp: 1, boot: 'verified' });
    const inTee = await attestWithChain(lenient);
    const teeId = (await lenient.attestAndroidPlayIntegrity(inTee.input)).keyId!;
    expect(JSON.parse((await store.get(`android:${teeId}`))!)).not.toHaveProperty('sb');
    // A TEE key whose description claims StrongBox, under a chain that says TEE.
    const claim = await attestWithChain(lenient, { securityLevel: 2 });
    await expect(lenient.attestAndroidPlayIntegrity(claim.input)).rejects.toMatchObject({ message: expect.stringContaining('not backed') });

    const strict = build({ hardwareKey: { rootCertificates: roots, revocationList: false, requireStrongBox: true } }, { store });
    await expect(refresh(strict, inStrongBox.key, strongBoxId)).resolves.toBeDefined();
    await expect(refresh(strict, inTee.key, teeId)).rejects.toMatchObject({ code: 'reattestation_required', message: expect.stringContaining('StrongBox') });

    const factory = await createFakeKeystore({ provisioning: 'factory' });
    const mixed = build({ hardwareKey: { rootCertificates: [...roots, factory.rootPem], revocationList: false } }, { store });
    const fromFactory = await attestWithChain(mixed, {}, factory);
    const factoryId = (await mixed.attestAndroidPlayIntegrity(fromFactory.input)).keyId!;
    const rkpOnly = build({ hardwareKey: { rootCertificates: [...roots, factory.rootPem], revocationList: false, requireRemoteProvisioning: true } }, { store });
    await expect(refresh(rkpOnly, fromFactory.key, factoryId)).rejects.toMatchObject({ message: expect.stringContaining('Remote Key Provisioning') });
    await expect(refresh(rkpOnly, inTee.key, teeId)).resolves.toBeDefined();
    const verifiedOnly = build(hardwareKey({ bootStates: ['unverified'] }), { store });
    await expect(refresh(verifiedOnly, inTee.key, teeId)).rejects.toMatchObject({ message: expect.stringContaining('boot state') });
  });

  it('ignores a chain while off, and sends keys registered without one back to attest once on', async () => {
    const store = new MemoryStore(() => clock);
    const before = build({}, { store });
    const { key, input } = await attestWithChain(before);
    const { keyId } = await before.attestAndroidPlayIntegrity({ ...input, certificateChain: ['not', 'checked'] });
    await expect(refresh(before, key, keyId!)).resolves.toBeDefined();
    expect(await before.handle('android/play-integrity', { ...input, certificateChain: Array(9).fill('AAAA') })).toMatchObject({ status: 400 });

    const after = build(hardwareKey(), { store });
    await expect(refresh(after, key, keyId!)).rejects.toMatchObject({
      code: 'reattestation_required',
      message: expect.stringContaining('certificate chain'),
    });
    const tighter = build(hardwareKey({ requireStrongBox: true }), { store });
    const registered = await attestWithChain(after);
    const second = await after.attestAndroidPlayIntegrity(registered.input);
    await expect(refresh(tighter, registered.key, second.keyId!)).rejects.toMatchObject({
      code: 'reattestation_required',
      message: expect.stringContaining('StrongBox'),
    });
  });

  it('re-checks revocations when the key refreshes', async () => {
    const state = { entries: {} as Record<string, { status: string }>, calls: 0 };
    const fetcher = (async () => {
      state.calls++;
      return Response.json({ entries: state.entries }, { headers: { 'cache-control': 'public, max-age=86400' } });
    }) as unknown as typeof fetch;
    const service = build({ hardwareKey: { rootCertificates: [keystore.rootPem], revocationList: { fetch: fetcher } }, reattestAfterSeconds: 30 * 86_400 });
    const { key, input } = await attestWithChain(service);
    const { keyId } = await service.attestAndroidPlayIntegrity(input);
    await expect(refresh(service, key, keyId!)).resolves.toBeDefined();
    expect(() => build({ hardwareKey: { revocationList: null as never } })).toThrow(/revocationList must be false or an object/);
    expect(() => build({ checkVerdict: true as never })).toThrow(/checkVerdict must be a function/);

    // Google revokes the device's attestation key; the list is refreshed a day later.
    state.entries = { a03: { status: 'REVOKED' } };
    const start = clock;
    clock += 86_401_000;
    try {
      await expect(refresh(service, key, keyId!)).rejects.toMatchObject({
        code: 'reattestation_required',
        message: expect.stringContaining('revoked'),
      });
      const blocked = await attestWithChain(service);
      await expect(service.attestAndroidPlayIntegrity(blocked.input)).rejects.toMatchObject({
        code: 'attestation_rejected',
        message: expect.stringContaining('revoked'),
      });
    } finally {
      clock = start;
    }
    expect(state.calls).toBe(2);
  });
});

describe('Play Integrity, decoded by Google', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const serviceAccount = {
    client_email: 'integrity@example.iam.gserviceaccount.com',
    private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };

  /** Stands in for oauth2.googleapis.com and playintegrity.googleapis.com. */
  function fakeGoogle(answer?: (url: URL) => Response | undefined) {
    const calls: string[] = [];
    const verdicts = new Map<string, IntegrityVerdict>();
    let issued = 0;
    const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push(`${url.host}${url.pathname}`);
      const custom = answer?.(url);
      if (custom) return custom;
      if (url.host === 'oauth2.googleapis.com') {
        const form = new URLSearchParams(String(init?.body));
        const [header, claims, signature] = form.get('assertion')!.split('.');
        const valid = nodeVerify('sha256', utf8(`${header}.${claims}`), publicKey, base64Decode(signature));
        const decoded = JSON.parse(Buffer.from(claims, 'base64url').toString());
        if (!valid || decoded.iss !== serviceAccount.client_email || !decoded.scope.includes('playintegrity')) {
          return Response.json({ error: 'invalid_grant' }, { status: 400 });
        }
        return Response.json({ access_token: `access-${++issued}`, expires_in: 3599, token_type: 'Bearer' });
      }
      const authorization = new Headers(init?.headers).get('authorization');
      if (!authorization?.startsWith('Bearer access-')) return Response.json({ error: { message: 'unauthenticated' } }, { status: 401 });
      if (url.pathname !== `/v1/${PACKAGE}:decodeIntegrityToken`) return Response.json({ error: { message: 'package' } }, { status: 403 });
      const payload = verdicts.get(JSON.parse(String(init?.body)).integrityToken);
      if (!payload) return Response.json({ error: { message: 'Integrity token cannot be decoded.' } }, { status: 400 });
      return Response.json({ tokenPayloadExternal: payload });
    }) as typeof globalThis.fetch;
    // Standard-request tokens are opaque to the server: Google maps them to verdicts.
    const token = async (payload: IntegrityVerdict) => {
      const opaque = `standard-${verdicts.size}`;
      verdicts.set(opaque, payload);
      return opaque;
    };
    return { fetch, calls, token };
  }

  const standard = (hash: string) =>
    verdict(hash, { requestDetails: { requestPackageName: PACKAGE, requestHash: hash, timestampMillis: String(clock) } });

  it('decodes through decodeIntegrityToken with a service account token, reused until it expires', async () => {
    const google = fakeGoogle();
    const service = build({ responseKeys: undefined, googleApi: { serviceAccount: JSON.stringify(serviceAccount), fetch: google.fetch } });
    const first = await attest(service, { edit: standard, token: google.token });
    const second = await attest(service, { edit: standard, token: google.token });
    await expect(Promise.all([first.result, second.result])).resolves.toHaveLength(2);
    expect(google.calls).toEqual([
      'oauth2.googleapis.com/token',
      `playintegrity.googleapis.com/v1/${PACKAGE}:decodeIntegrityToken`,
      `playintegrity.googleapis.com/v1/${PACKAGE}:decodeIntegrityToken`,
    ]);

    clock += 3600_000;
    try {
      await expect((await attest(service, { edit: standard, token: google.token })).result).resolves.toBeDefined();
    } finally {
      clock -= 3600_000;
    }
    expect(google.calls.filter((call) => call.startsWith('oauth2')).length).toBe(2);
  });

  it('starts a new token exchange when one never settles, and keeps nobody waiting for it', async () => {
    let hang = true;
    const google = fakeGoogle((url) => (hang && url.host === 'oauth2.googleapis.com' ? (new Promise<never>(() => undefined) as never) : undefined));
    const service = build({ responseKeys: undefined, googleApi: { serviceAccount, fetch: google.fetch } });
    const started = clock;
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      // Two requests share the exchange, whose request was cancelled: it never answers.
      const stuck = [await attest(service, { edit: standard, token: google.token }), await attest(service, { edit: standard, token: google.token })];
      const outcomes = Promise.allSettled(stuck.map((attempt) => attempt.result));
      // Both are waiting once each has set its own deadline.
      while (vi.getTimerCount() < 2) await new Promise((resolve) => setImmediate(resolve));
      await vi.advanceTimersByTimeAsync(16_000);
      for (const outcome of await outcomes) expect(outcome).toMatchObject({ status: 'rejected', reason: { code: 'provider_unavailable', status: 503 } });
      expect(google.calls).toEqual(['oauth2.googleapis.com/token']);

      // Later requests do not wait for it either: they exchange again.
      hang = false;
      clock += 16_000;
      await expect((await attest(service, { edit: standard, token: google.token })).result).resolves.toBeDefined();
      expect(google.calls.filter((call) => call.startsWith('oauth2')).length).toBe(2);
    } finally {
      clock = started;
      vi.useRealTimers();
    }
  });

  it('accepts an access token from the caller instead of a service account', async () => {
    const google = fakeGoogle();
    let asked = 0;
    const service = build({
      responseKeys: undefined,
      googleApi: { getAccessToken: async () => `access-from-caller-${++asked}`, fetch: google.fetch },
    });
    await expect((await attest(service, { edit: standard, token: google.token })).result).resolves.toBeDefined();
    expect(asked).toBe(1);
    expect(google.calls.some((call) => call.startsWith('oauth2'))).toBe(false);
  });

  it('maps Google failures to client and server errors', async () => {
    const answers: Array<[Response | Error, string, number?]> = [
      [Response.json({ error: { message: 'quota' } }, { status: 429, headers: { 'retry-after': '120' } }), 'provider_unavailable', 120],
      [Response.json({ error: { message: 'backend' } }, { status: 503 }), 'provider_unavailable'],
      [Response.json({ error: { message: 'Play Integrity API has not been used in project' } }, { status: 403 }), 'misconfigured'],
      [new Error('ECONNRESET'), 'provider_unavailable'],
    ];
    for (const [answer, code, retryAfterSeconds] of answers) {
      const google = fakeGoogle((url) => {
        if (url.host !== 'playintegrity.googleapis.com') return undefined;
        if (answer instanceof Error) throw answer;
        return answer.clone();
      });
      const service = build({ responseKeys: undefined, googleApi: { serviceAccount, fetch: google.fetch } });
      const failure = await attest(service, { edit: standard, token: google.token }).then(({ result }) => result.catch((error) => error));
      expect(failure).toMatchObject({ code });
      if (retryAfterSeconds) expect(service.errorResult(failure).headers['retry-after']).toBe(String(retryAfterSeconds));
    }

    // A token Google cannot decode is the client's problem, not an outage.
    const google = fakeGoogle();
    const service = build({ responseKeys: undefined, googleApi: { serviceAccount, fetch: google.fetch } });
    const { input } = await attest(service, { edit: standard, token: google.token });
    await expect(service.attestAndroidPlayIntegrity({ ...input, integrityToken: 'forged' })).rejects.toMatchObject({
      code: 'attestation_rejected',
    });

    // A rejected service account key is a configuration problem.
    const refused = fakeGoogle((url) => (url.host === 'oauth2.googleapis.com' ? Response.json({ error: 'invalid_grant' }, { status: 400 }) : undefined));
    const badKey = build({ responseKeys: undefined, googleApi: { serviceAccount, fetch: refused.fetch } });
    await expect((await attest(badKey, { edit: standard, token: refused.token })).result).rejects.toMatchObject({ code: 'misconfigured' });
  });

  it('stops calling Google once maxDecodesPerMinute is spent, and resumes as the minute passes', async () => {
    const google = fakeGoogle();
    const decodes = () => google.calls.filter((call) => call.startsWith('playintegrity')).length;
    const service = build({ responseKeys: undefined, googleApi: { serviceAccount, fetch: google.fetch, maxDecodesPerMinute: 2 } });
    const started = clock;
    try {
      // Whatever the token: one that Google refuses spends the budget like any other.
      const forged = async () => {
        const key = await createDeviceKey();
        const { challenge } = await service.createChallenge();
        const input = { challenge, integrityToken: 'forged', publicKey: key.publicKey, signature: await key.sign(challenge) };
        return service.attestAndroidPlayIntegrity(input).catch((error) => error);
      };
      expect(await forged()).toMatchObject({ code: 'attestation_rejected' });
      expect(await forged()).toMatchObject({ code: 'attestation_rejected' });
      for (let i = 0; i < 5; i++) {
        const refused = await forged();
        expect(refused).toMatchObject({ code: 'provider_unavailable', status: 503, message: expect.stringContaining('maxDecodesPerMinute') });
        expect(service.errorResult(refused).headers['retry-after']).toBe('30');
      }
      expect(decodes()).toBe(2);

      clock += 30_000; // half a minute buys one of the two back
      await expect((await attest(service, { edit: standard, token: google.token })).result).resolves.toBeDefined();
      expect(await forged()).toMatchObject({ code: 'provider_unavailable' });
      expect(decodes()).toBe(3);

      clock += 3600_000; // a long quiet period saves up no more than a minute's worth
      expect(await forged()).toMatchObject({ code: 'attestation_rejected' });
      expect(await forged()).toMatchObject({ code: 'attestation_rejected' });
      expect(await forged()).toMatchObject({ code: 'provider_unavailable' });
      expect(decodes()).toBe(5);
    } finally {
      clock = started;
    }
  });

  it('needs to know the package when several are configured', async () => {
    const google = fakeGoogle();
    const service = build(
      { responseKeys: undefined, googleApi: { serviceAccount, fetch: google.fetch } },
      { android: { packageName: [PACKAGE, 'com.example.other'] } },
    );
    await expect((await attest(service, { edit: standard, token: google.token })).result).rejects.toMatchObject({
      code: 'invalid_request',
      message: expect.stringContaining('packageName is required'),
    });
    await expect((await attest(service, { edit: standard, token: google.token, packageName: PACKAGE })).result).resolves.toBeDefined();
  });
});

describe('Choosing the Android flow', () => {
  it('accepts one flow at a time, and sends keys from the other one back to attest', async () => {
    const store = new MemoryStore(() => clock);
    // The same store and secret, configured for one flow or the other, as across a redeploy.
    const integrityServer = build({}, { store });
    const hardwareServer = build(null, { store });

    const integrity = await attest(integrityServer);
    const viaIntegrity = await integrity.result;
    const { challenge } = await hardwareServer.createChallenge();
    const hardware = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const viaHardware = await hardwareServer.attestAndroidKeyAttestation({ challenge, certificateChain: hardware.chain, signature: await hardware.sign(challenge) });
    const hardwareKey = { sign: hardware.sign } as FakeDeviceKey;

    // Each server takes its own flow only, so a device cannot pick the easier one.
    const next = await integrityServer.createChallenge();
    await expect(
      integrityServer.attestAndroidKeyAttestation({ challenge: next.challenge, certificateChain: hardware.chain, signature: await hardware.sign(next.challenge) }),
    ).rejects.toMatchObject({ code: 'platform_not_configured' });
    await expect((await attest(hardwareServer)).result).rejects.toMatchObject({ code: 'platform_not_configured' });

    // And refreshes the keys registered through it, while the others must attest again.
    await expect(refresh(integrityServer, integrity.key, viaIntegrity.keyId!)).resolves.toBeDefined();
    await expect(refresh(integrityServer, hardwareKey, viaHardware.keyId!)).rejects.toMatchObject({ code: 'reattestation_required' });
    await expect(refresh(hardwareServer, hardwareKey, viaHardware.keyId!)).resolves.toBeDefined();
    await expect(refresh(hardwareServer, integrity.key, viaIntegrity.keyId!)).rejects.toMatchObject({ code: 'reattestation_required' });

    // A tightened Play Integrity policy sends its keys back to attest too.
    for (const tightened of [
      { deviceIntegrity: ['MEETS_STRONG_INTEGRITY'] },
      { playProtect: ['NO_ISSUES'] },
    ] as Array<Partial<PlayIntegrityConfig>>) {
      await expect(refresh(build(tightened, { store }), integrity.key, viaIntegrity.keyId!)).rejects.toMatchObject({
        code: 'reattestation_required',
      });
    }
    const otherSigner = build({}, { store, android: { certificateSha256Digests: ['08'.repeat(32)] } });
    await expect(refresh(otherSigner, integrity.key, viaIntegrity.keyId!)).rejects.toMatchObject({
      code: 'reattestation_required',
      message: 'app signing certificate is no longer accepted',
    });
    // Licensed at registration, so requiring it changes nothing for this key.
    await expect(refresh(build({ requireLicensed: true }, { store }), integrity.key, viaIntegrity.keyId!)).resolves.toBeDefined();
  });

  it('asks Play Integrity keys to attest again after their own, shorter lifetime', async () => {
    const service = build({ reattestAfterSeconds: 3600 });
    const integrity = await attest(service);
    const { keyId } = await integrity.result;
    clock += 3599_000;
    try {
      await expect(refresh(service, integrity.key, keyId!)).resolves.toBeDefined();
      // The record expires with the key's lifetime; either answer sends the app back to attest.
      clock += 1000;
      await expect(refresh(service, integrity.key, keyId!)).rejects.toMatchObject({ code: 'unknown_key' });
    } finally {
      clock -= 3600_000;
    }
  });

  it('lets Play Integrity keys refresh for 30 days by default', async () => {
    const service = build();
    const integrity = await attest(service);
    const { keyId } = await integrity.result;
    const lifetime = 30 * 86_400_000;
    clock += lifetime - 1000;
    try {
      await expect(refresh(service, integrity.key, keyId!)).resolves.toBeDefined();
      clock += 1000;
      await expect(refresh(service, integrity.key, keyId!)).rejects.toMatchObject({ code: 'unknown_key' });
    } finally {
      clock -= lifetime;
    }
  });

  it('rejects configurations that cannot work', () => {
    const misconfigured = (integrity: Partial<PlayIntegrityConfig> | null, android: Partial<AndroidConfig> = {}) =>
      expect(() => build(integrity, { android })).toThrow(expect.objectContaining({ code: 'misconfigured' }));
    misconfigured({ responseKeys: undefined });
    misconfigured({ googleApi: { serviceAccount: '{}' } });
    misconfigured({ googleApi: { getAccessToken: async () => 'x' } }); // and responseKeys: two ways to decode
    misconfigured({ responseKeys: { decryptionKey: 'AAAA', verificationKey: play.responseKeys.verificationKey } });
    // Keys of the wrong kind, which only an import or the first request would otherwise show.
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ type: 'spki', format: 'der' });
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' });
    const offCurve = Buffer.from(play.responseKeys.verificationKey, 'base64');
    offCurve[offCurve.length - 1] ^= 1;
    for (const verificationKey of [
      p384.toString('base64'),
      rsa.toString('base64'),
      offCurve.toString('base64'),
      play.responseKeys.verificationKey.slice(0, 80),
      'AAAA',
    ]) {
      misconfigured({ responseKeys: { decryptionKey: play.responseKeys.decryptionKey, verificationKey } });
    }
    const ecPrivateKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pkcs1 = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
    for (const private_key of ['not a key', ecPrivateKey, pkcs1]) {
      misconfigured({ responseKeys: undefined, googleApi: { serviceAccount: { client_email: 'integrity@example.iam.gserviceaccount.com', private_key } } });
    }
    // A service account that could only fail at the first attestation, or send its assertion in the clear.
    const account = { client_email: 'integrity@example.iam.gserviceaccount.com', private_key: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
    for (const token_uri of ['http://oauth2.googleapis.com/token', 'oauth2.googleapis.com/token', 'not a url', '', 42 as never, {} as never]) {
      expect(() => build({ responseKeys: undefined, googleApi: { serviceAccount: { ...account, token_uri } } }), String(token_uri)).toThrow(
        expect.objectContaining({ code: 'misconfigured', message: expect.stringContaining('token_uri') }),
      );
    }
    for (const token_uri of [undefined, null as never, 'https://oauth2.googleapis.com/token']) {
      expect(() => build({ responseKeys: undefined, googleApi: { serviceAccount: { ...account, token_uri } } })).not.toThrow();
    }
    misconfigured({ responseKeys: undefined, googleApi: { serviceAccount: { ...account, client_email: '' } } });
    misconfigured({ responseKeys: undefined, googleApi: { getAccessToken: 'token' as never } });
    misconfigured({ responseKeys: undefined, googleApi: { getAccessToken: async () => 'x', fetch: 'fetch' as never } });
    misconfigured({ responseKeys: undefined, googleApi: 'service-account.json' as never });
    misconfigured({ responseKeys: undefined, googleApi: [] as never });
    misconfigured({ responseKeys: 'keys' as never });
    for (const maxDecodesPerMinute of [0, -1, 1.5, Number.NaN, '60' as never]) {
      misconfigured({ responseKeys: undefined, googleApi: { getAccessToken: async () => 'x', maxDecodesPerMinute } });
    }
    expect(() => build({ responseKeys: undefined, googleApi: { getAccessToken: async () => 'x', maxDecodesPerMinute: 60 } })).not.toThrow();
    misconfigured({ hardwareKey: { bootStates: ['locked' as never] } });
    misconfigured({ appRecognition: ['UNEVALUATED' as never] });
    misconfigured({ appRecognition: [] });
    misconfigured({ deviceIntegrity: ['MEETS_EVERYTHING' as never] });
    misconfigured({ playProtect: ['FINE' as never] });
    misconfigured({ reattestAfterSeconds: 0 });
    misconfigured(null, { keyAttestation: undefined }); // no flow
    misconfigured({}, { keyAttestation: {} }); // both flows
    expect(() => build(null)).not.toThrow();
  });
});
