import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { MemoryStore, createAppCheck, type AppCheckConfig } from '../src/index';
import { base64UrlEncode, utf8 } from '../src/util/bytes';
import { createFakeApple, type FakeApple } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const DEBUG_TOKEN = 'debug-token-debug-token-debug-token-0001';
const APP_ID = 'ABCDE12345.com.example.app';

const p256 = () =>
  generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

let apple: FakeApple;
let current: ReturnType<typeof p256>;
let previous: ReturnType<typeof p256>;
beforeAll(async () => {
  apple = await createFakeApple();
  current = p256();
  previous = p256();
});

const decode = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

function issuer(overrides: Partial<AppCheckConfig> = {}) {
  return createAppCheck({
    secret: SECRET,
    store: new MemoryStore(),
    ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app', rootCertificate: apple.rootPem },
    tokenKeys: { privateKey: current.privateKey },
    debugTokens: [DEBUG_TOKEN],
    ...overrides,
  });
}

async function iosToken(appCheck: ReturnType<typeof createAppCheck>): Promise<string> {
  const device = await apple.createDevice(APP_ID);
  const { challenge } = await appCheck.createChallenge();
  return (await appCheck.attestIos({ keyId: device.keyId, challenge, attestation: await device.attest(challenge) })).token;
}

/** A token with the given header and claims, signed with an ES256 key of the caller's choosing. */
function forge(header: object, payload: object, privateKeyPem: string): string {
  const input = `${base64UrlEncode(utf8(JSON.stringify(header)))}.${base64UrlEncode(utf8(JSON.stringify(payload)))}`;
  const signature = nodeSign('sha256', Buffer.from(input), { key: privateKeyPem, dsaEncoding: 'ieee-p1363' });
  return `${input}.${signature.toString('base64url')}`;
}

describe('ES256 tokens (tokenKeys)', () => {
  it('are verified with the public key alone, by a service that cannot issue them', async () => {
    const token = await iosToken(issuer());
    const [header] = token.split('.');
    expect(decode(header)).toEqual({ alg: 'ES256', kid: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), typ: 'JWT' });

    const verifier = createAppCheck({ tokenKeys: { publicKeys: [current.publicKey] } });
    await expect(verifier.verifyToken(token)).resolves.toMatchObject({ platform: 'ios', appId: APP_ID });

    // No private key, no secret: nothing to make challenges with, and tokens could only be
    // issued for a configured platform, which needs the private key (see below).
    await expect(verifier.createChallenge()).rejects.toMatchObject({ code: 'not_found' });
    expect(await verifier.handle('challenge', {})).toMatchObject({ status: 404 });
  });

  it('are refused under another key, an unknown kid, or a forged signature', async () => {
    const token = await iosToken(issuer());
    const stranger = createAppCheck({ tokenKeys: { publicKeys: [previous.publicKey] } });
    await expect(stranger.verifyToken(token)).rejects.toMatchObject({ code: 'token_invalid' });

    const [header, payload] = token.split('.');
    const claims = decode(payload);
    const { kid } = decode(header);
    const verifier = createAppCheck({ tokenKeys: { publicKeys: [current.publicKey] } });
    const attacker = p256();
    // Signed by the attacker, claiming to be the configured key, or naming the attacker's own.
    for (const forged of [
      forge({ alg: 'ES256', kid, typ: 'JWT' }, claims, attacker.privateKey),
      forge({ alg: 'ES256', kid: 'attacker', typ: 'JWT' }, claims, attacker.privateKey),
      forge({ alg: 'ES256', typ: 'JWT' }, claims, attacker.privateKey),
      forge({ alg: 'ES256', kid, typ: 'JWT', jwk: { kty: 'EC' } }, claims, attacker.privateKey),
    ]) {
      await expect(verifier.verifyToken(forged)).rejects.toMatchObject({ code: 'token_invalid' });
    }
    // Claims edited after signing.
    const edited = `${header}.${base64UrlEncode(utf8(JSON.stringify({ ...claims, app: 'ABCDE12345.com.evil' })))}.${token.split('.')[2]}`;
    await expect(verifier.verifyToken(edited)).rejects.toMatchObject({ code: 'token_invalid' });
  });

  it('never cross over to or from HS256', async () => {
    const es256 = await iosToken(issuer());
    const hs256Server = issuer({ tokenKeys: undefined });
    const hs256 = await iosToken(hs256Server);
    expect(decode(hs256.split('.')[0])).toEqual({ alg: 'HS256', typ: 'JWT' });

    await expect(hs256Server.verifyToken(es256)).rejects.toMatchObject({ code: 'token_invalid', message: expect.stringContaining('algorithm') });
    // The same secret is still configured for challenges, but no longer signs tokens.
    await expect(issuer().verifyToken(hs256)).rejects.toMatchObject({ code: 'token_invalid', message: expect.stringContaining('algorithm') });
    const unsigned = `${base64UrlEncode(utf8('{"alg":"none","typ":"JWT"}'))}.${es256.split('.')[1]}.`;
    await expect(issuer().verifyToken(unsigned)).rejects.toMatchObject({ code: 'token_invalid' });
  });

  it('rotate: the previous key keeps working until it is removed', async () => {
    const old = await iosToken(issuer({ tokenKeys: { privateKey: previous.privateKey } }));
    const rotated = issuer({ tokenKeys: { privateKey: current.privateKey, publicKeys: [previous.publicKey] } });
    await expect(rotated.verifyToken(old)).resolves.toBeDefined();
    const fresh = await iosToken(rotated);
    const verifier = createAppCheck({ tokenKeys: { publicKeys: [current.publicKey, previous.publicKey] } });
    await expect(verifier.verifyToken(fresh)).resolves.toBeDefined();
    await expect(verifier.verifyToken(old)).resolves.toBeDefined();
    await expect(issuer().verifyToken(old)).rejects.toMatchObject({ code: 'token_invalid' });
  });

  it('are issued with low-s signatures, and the high-s twin is refused', async () => {
    const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const appCheck = issuer();
    for (let i = 0; i < 8; i++) {
      const token = await iosToken(appCheck);
      const [header, payload, signature] = token.split('.');
      const bytes = Buffer.from(signature, 'base64url');
      const s = BigInt(`0x${bytes.subarray(32).toString('hex')}`);
      expect(s <= N / 2n).toBe(true);
      // (r, n - s) is a valid signature too; accepting it would give the token a second spelling.
      const twin = Buffer.concat([bytes.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex')]);
      await expect(appCheck.verifyToken(`${header}.${payload}.${twin.toString('base64url')}`)).rejects.toMatchObject({
        code: 'token_invalid',
      });
    }
  });

  it('accept PEM with escaped line breaks, as environment variables often hold them', async () => {
    const escaped = (pem: string) => pem.trim().replace(/\n/g, '\\n');
    const appCheck = issuer({ tokenKeys: { privateKey: escaped(current.privateKey) } });
    const verifier = createAppCheck({ tokenKeys: { publicKeys: [escaped(current.publicKey)] } });
    await expect(verifier.verifyToken(await iosToken(appCheck))).resolves.toBeDefined();
  });

  it('fail before anything is stored when the private key cannot be used', async () => {
    // A key whose embedded public point is valid but belongs to another key: only an import shows it.
    const der = Buffer.from(current.privateKey.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
    const otherPoint = Buffer.from(previous.publicKey.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64').subarray(-65);
    const ownPoint = Buffer.from(current.publicKey.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64').subarray(-65);
    const at = der.indexOf(ownPoint);
    expect(at).toBeGreaterThan(0);
    otherPoint.copy(der, at);
    const store = new MemoryStore();
    const appCheck = issuer({
      store,
      tokenKeys: { privateKey: `-----BEGIN PRIVATE KEY-----\n${der.toString('base64')}\n-----END PRIVATE KEY-----` },
    });
    const device = await apple.createDevice(APP_ID);
    const { challenge } = await appCheck.createChallenge();
    const input = { keyId: device.keyId, challenge, attestation: await device.attest(challenge) };
    await expect(appCheck.attestIos(input)).rejects.toMatchObject({ code: 'misconfigured' });
    expect(await store.get(`ios:${Buffer.from(device.keyId, 'base64').toString('base64url')}`)).toBeNull();
    // Fixed configuration, same store: the attestation still goes through.
    await expect(issuer({ store }).attestIos(input)).resolves.toBeDefined();
  });

  it('reject key material that cannot work, when the instance is created', () => {
    const sec1 = generateKeyPairSync('ec', { namedCurve: 'P-256', privateKeyEncoding: { type: 'sec1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384', privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const explicit = generateKeyPairSync('ec', { namedCurve: 'P-256', paramEncoding: 'explicit', privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const pemOf = (label: string, der: Buffer) => `-----BEGIN ${label}-----\n${der.toString('base64')}\n-----END ${label}-----`;
    const derOf = (pem: string) => Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
    const offCurve = derOf(current.publicKey);
    offCurve[offCurve.length - 1] ^= 1;
    // The scalar: the 32-byte OCTET STRING right after the ECPrivateKey version (02 01 01 04 20).
    const zeroScalar = derOf(current.privateKey);
    const scalarAt = zeroScalar.indexOf(Buffer.from([0x02, 0x01, 0x01, 0x04, 0x20])) + 5;
    zeroScalar.fill(0, scalarAt, scalarAt + 32);
    const cases: Array<[AppCheckConfig, RegExp]> = [
      [{ secret: SECRET, tokenKeys: { privateKey: explicit.privateKey } }, /ec_param_enc:named_curve/],
      [{ tokenKeys: { publicKeys: [explicit.publicKey] } }, /ec_param_enc:named_curve/],
      [{ tokenKeys: { publicKeys: [current.publicKey, pemOf('PUBLIC KEY', offCurve)] } }, /publicKeys\[1\]/],
      [{ secret: SECRET, tokenKeys: { privateKey: pemOf('PRIVATE KEY', zeroScalar) } }, /P-256 private key/],
      [{ secret: SECRET, tokenKeys: { privateKey: sec1.privateKey } }, /openssl pkcs8 -topk8/],
      [{ secret: SECRET, tokenKeys: { privateKey: p384.privateKey } }, /P-256 private key/],
      [{ secret: SECRET, tokenKeys: { privateKey: rsa.privateKey } }, /P-256 private key/],
      [{ secret: SECRET, tokenKeys: { privateKey: current.publicKey } }, /P-256 private key/],
      [{ tokenKeys: { publicKeys: [p384.publicKey] } }, /publicKeys\[0\]/],
      [{ tokenKeys: { publicKeys: [current.publicKey, 'garbage'] } }, /publicKeys\[1\]/],
      [{ tokenKeys: { publicKeys: [current.privateKey] } }, /publicKeys\[0\]/],
      [{ tokenKeys: {} }, /privateKey, publicKeys, or both/],
      [{ tokenKeys: null as never }, /tokenKeys must be an object/],
      [{}, /secret is required/],
      // Challenges are HMACs: a service that attests still needs the secret.
      [{ store: new MemoryStore(), tokenKeys: { privateKey: current.privateKey }, ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' } }, /secret is required/],
      [{ secret: SECRET, store: new MemoryStore(), tokenKeys: { publicKeys: [current.publicKey] }, ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' } }, /privateKey is required/],
    ];
    for (const [config, message] of cases) {
      expect(() => createAppCheck(config), String(message)).toThrow(message);
    }
  });
});
