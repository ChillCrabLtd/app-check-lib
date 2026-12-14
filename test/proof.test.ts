import { beforeAll, describe, expect, it } from 'vitest';
import {
  MemoryStore,
  canonicalProofHost,
  createAppCheck,
  createProofMessage,
  proofAuthorizationDigest,
  proofBodyDigest,
  type AppCheck,
  type AppCheckConfig,
  type AppCheckStore,
} from '../src/index';
import { base64UrlEncode, utf8 } from '../src/util/bytes';
import { sha256 } from '../src/util/crypto';
import {
  PROOF_HOST,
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
let config: AppCheckConfig;
let ios: { device: FakeIosDevice; token: string };
let otherIos: { device: FakeIosDevice; token: string };
let android: { key: FakeKeystoreKey; token: string };

beforeAll(async () => {
  const apple = await createFakeApple();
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
  };
  service = createAppCheck(config);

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
  android = { key, token: (await service.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).token };
});

const request = { host: PROOF_HOST, method: 'POST', path: '/api/orders?page=2', body: '{"item":42}', authorization: 'Bearer user-1' };
// Opts out of the body comparison: the signed digest is still covered by the signature.
const target = { host: request.host, method: request.method, path: request.path, body: 'unchecked' as const, authorization: request.authorization };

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

  it('bind the host, method, path, query and body', async () => {
    const token = await service.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    const body = utf8(request.body);
    const variants = [
      { ...request, host: 'payments.example.com', body },
      { ...request, host: `${PROOF_HOST}:8443`, body },
      { ...request, host: '', body },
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
    await expect(service.verifyProof(token, { proof, ...target })).resolves.toBeUndefined();
    // The host is compared in canonical form: case, a trailing dot and the default port do not matter.
    await expect(service.verifyProof(token, { proof, ...target, host: 'API.Example.com.:443' })).resolves.toBeUndefined();
    const [timestamp, nonce, , signature] = proof.split('.');
    const swapped = `${timestamp}.${nonce}.${await proofBodyDigest(utf8('{"item":43}'))}.${signature}`;
    await expect(service.verifyProof(token, { proof: swapped, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
    const renonced = `${timestamp}.${'B'.repeat(22)}.${proof.split('.')[2]}.${signature}`;
    await expect(service.verifyProof(token, { proof: renonced, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
  });

  it('require the body, or an explicit opt-out', async () => {
    const token = await service.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    // Leaving the body out is a bug in the server, not in the request: it must not skip the comparison.
    for (const body of [undefined, request.body, 42]) {
      await expect(service.verifyProof(token, { proof, ...target, body: body as never })).rejects.toMatchObject({
        code: 'misconfigured',
        status: 500,
      });
    }
    // Reported with debug tokens too, so it shows up in development.
    const debugToken = 'debug-token-debug-token-debug-token-0001';
    const development = createAppCheck({ ...config, debugTokens: [debugToken] });
    const debug = await development.verifyToken((await development.exchangeDebugToken({ debugToken, platform: 'android' })).token);
    await expect(development.verifyProof(debug, { proof: undefined, ...target, body: undefined as never })).rejects.toMatchObject({
      code: 'misconfigured',
    });
    await expect(development.verifyProof(debug, { proof: undefined, ...target, body: null })).resolves.toBeUndefined();
    // Any kind of byte array will do.
    const bytes = utf8(request.body);
    for (const body of [bytes.slice().buffer, Buffer.from(bytes), new DataView(bytes.slice().buffer)]) {
      await expect(service.verifyProof(token, { proof, ...target, body: body as never })).resolves.toBeUndefined();
    }
  });

  it('only reads the body after the signature checks out', async () => {
    const token = await service.verifyToken(android.token);
    let reads = 0;
    const body = async () => {
      reads++;
      return utf8(request.body);
    };
    const unsigned = `${Math.floor(clock / 1000)}.${'A'.repeat(22)}.AAAA.AAAA`;
    await expect(service.verifyProof(token, { proof: unsigned, ...request, body })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    expect(reads).toBe(0);
    await service.verifyProof(token, { proof: await makeProof(android.key.sign, request), ...request, body });
    expect(reads).toBe(1);
  });

  it('expire', async () => {
    const token = await service.verifyToken(android.token);
    const now = Math.floor(clock / 1000);
    const input = { host: PROOF_HOST, method: 'GET', path: '/api/me', authorization: null };
    // Default proofMaxAgeSeconds: 60.
    for (const [offset, ok] of [[-59, true], [60, true], [-61, false], [61, false], [-299, false]] as const) {
      const proof = await makeProof(android.key.sign, { ...input, timestamp: now + offset });
      const result = service.verifyProof(token, { proof, ...input, body: null });
      if (ok) await expect(result).resolves.toBeUndefined();
      else await expect(result).rejects.toMatchObject({ code: 'proof_invalid', message: expect.stringContaining('window') });
    }
  });

  it('reject malformed proofs', async () => {
    const token = await service.verifyToken(android.token);
    const now = Math.floor(clock / 1000);
    const nonce = 'A'.repeat(22);
    for (const proof of [
      'garbage',
      'a.b.c.d',
      `${now}.x.!!!`, // three parts, without a nonce
      `${now}.short.AAAA.AAAA`,
      `${now}.${'A'.repeat(65)}.AAAA.AAAA`,
      `${now}.${nonce}.x.!!!`,
      `${'9'.repeat(40)}.${nonce}.a.b`,
      'x'.repeat(5000),
    ]) {
      await expect(service.verifyProof(token, { proof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
    }
  });

  it('treat a token or proof that is not a string as invalid, not as a server error', async () => {
    // What some frameworks hand over for a header sent twice.
    await expect(service.verifyToken([android.token] as never)).rejects.toMatchObject({ code: 'token_invalid', status: 401 });
    await expect(service.verifyToken({} as never)).rejects.toMatchObject({ code: 'token_invalid' });
    const token = await service.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    for (const value of [[proof], { proof }, 42]) {
      await expect(service.verifyProof(token, { proof: value as never, ...target })).rejects.toMatchObject({ code: 'proof_invalid', status: 401 });
      await expect(service.check({ token: android.token, proof: value as never, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
    }
    await expect(service.verifyProof(token, { proof: '', ...target })).rejects.toMatchObject({ code: 'proof_missing' });
  });

  it('keep telling devices apart once their keys are cached', async () => {
    const tokens = { ios: await service.verifyToken(ios.token), otherIos: await service.verifyToken(otherIos.token), android: await service.verifyToken(android.token) };
    for (let round = 0; round < 3; round++) {
      const iosProof = await makeProof((message) => ios.device.assert(message), request);
      const androidProof = await makeProof(android.key.sign, request);
      await expect(service.verifyProof(tokens.ios, { proof: iosProof, ...target })).resolves.toBeUndefined();
      await expect(service.verifyProof(tokens.android, { proof: androidProof, ...target })).resolves.toBeUndefined();
      await expect(service.verifyProof(tokens.otherIos, { proof: iosProof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
      await expect(service.verifyProof(tokens.ios, { proof: androidProof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
    }
    // An assertion for another app is refused, whoever signed it.
    const elsewhere = { ...tokens.ios, appId: 'ABCDE12345.com.example.other' };
    const iosProof = await makeProof((message) => ios.device.assert(message), request);
    await expect(service.verifyProof(elsewhere, { proof: iosProof, ...target })).rejects.toMatchObject({ code: 'proof_invalid' });
  });

  it('sign the digest of zero bytes for a request without a body or Authorization', async () => {
    const empty = base64UrlEncode(await sha256(new Uint8Array(0)));
    for (const body of [undefined, null, new Uint8Array(0)]) expect(await proofBodyDigest(body)).toBe(empty);
    for (const authorization of [undefined, null, '', ' \t ']) expect(await proofAuthorizationDigest(authorization)).toBe(empty);
    expect(await proofBodyDigest(utf8('x'))).not.toBe(empty);

    const token = await service.verifyToken(android.token);
    const bare = { host: PROOF_HOST, method: 'GET', path: '/api/me' };
    const proof = await makeProof(android.key.sign, bare);
    for (const body of [null, new Uint8Array(0), new ArrayBuffer(0) as never, async () => new Uint8Array(0)]) {
      await expect(service.verifyProof(token, { proof, ...bare, body, authorization: undefined })).resolves.toBeUndefined();
    }
    await expect(service.verifyProof(token, { proof, ...bare, body: utf8('x'), authorization: undefined })).rejects.toMatchObject({
      message: expect.stringContaining('does not match the signed digest'),
    });
  });

  it('use the documented message format', async () => {
    // The same vector is in the comments of the Swift and Kotlin clients: a port must produce it exactly.
    const message = createProofMessage({
      host: 'API.Example.com:443',
      method: 'post',
      path: '/api/orders?page=2',
      timestamp: 1700000000,
      nonce: 'AAECAwQFBgcICQoLDA0ODw',
      bodyDigest: 'vHlB39UT0/KDXUZX5Su9O9WV3NTPa+Ezu9WqOwubvZg=',
      authorizationDigest: await proofAuthorizationDigest(' Bearer user-token-1\t'),
    });
    expect(message).toBe(
      'app-check-proof:v1\napi.example.com\nPOST\n/api/orders?page=2\n1700000000\nAAECAwQFBgcICQoLDA0ODw\nvHlB39UT0/KDXUZX5Su9O9WV3NTPa+Ezu9WqOwubvZg=\n5Bfc8FqOuHyHa9m9aSa3A5PjwXvkbBwlirdlZ-OEg-k',
    );
    expect(Buffer.from(await sha256(utf8(message))).toString('hex')).toBe(
      'db9b4ed9fd398834f357e5e09b557ef63ea0ac266016860593babc2a7de7abad',
    );
    expect(Buffer.from(await sha256(utf8(request.body))).toString('base64')).toBe('vHlB39UT0/KDXUZX5Su9O9WV3NTPa+Ezu9WqOwubvZg=');
    // Without an Authorization header: the digest of zero bytes.
    expect(await proofAuthorizationDigest(null)).toBe('47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU');
    expect(await proofAuthorizationDigest(undefined)).toBe(await proofAuthorizationDigest(''));
  });

  it('bind the Authorization header', async () => {
    const token = await service.verifyToken(android.token);
    const body = utf8(request.body);
    const signed = await makeProof(android.key.sign, request);
    await expect(service.verifyProof(token, { proof: signed, ...request, body })).resolves.toBeUndefined();
    // HTTP drops surrounding spaces and tabs, so they do not count.
    await expect(service.verifyProof(token, { proof: signed, ...request, body, authorization: ` ${request.authorization}\t` })).resolves.toBeUndefined();
    // Another account's credentials, or none, with a proof signed for these.
    for (const authorization of ['Bearer user-2', 'bearer user-1', null, undefined]) {
      await expect(service.verifyProof(token, { proof: signed, ...request, body, authorization })).rejects.toMatchObject({
        code: 'proof_invalid',
      });
    }
    // Credentials added to a proof signed without any.
    const anonymous = await makeProof(android.key.sign, { ...request, authorization: null });
    await expect(service.verifyProof(token, { proof: anonymous, ...request, body, authorization: null })).resolves.toBeUndefined();
    await expect(service.verifyProof(token, { proof: anonymous, ...request, body })).rejects.toMatchObject({ code: 'proof_invalid' });
    // On iOS too, where the proof is an App Attest assertion.
    const ios = await service.verifyToken(otherIos.token);
    const assertion = await makeProof((message) => otherIos.device.assert(message), request);
    await expect(service.verifyProof(ios, { proof: assertion, ...request, body, authorization: 'Bearer user-2' })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    // From a Request, verifyRequest reads the header itself.
    const url = `https://${PROOF_HOST}${request.path}`;
    const send = (authorization: string) =>
      service.verifyRequest(
        new Request(url, { method: 'POST', headers: { 'x-app-check': android.token, 'x-app-check-proof': signed, authorization }, body: request.body }),
      );
    await expect(send(request.authorization)).resolves.toBeDefined();
    await expect(send('Bearer user-2')).rejects.toMatchObject({ code: 'proof_invalid' });
    // A proof in the earlier format, without the Authorization line, is refused.
    const [timestamp, nonce, digest] = signed.split('.');
    const v1 = `app-check-proof:v1\n${PROOF_HOST}\nPOST\n${request.path}\n${timestamp}\n${nonce}\n${digest}`;
    const old = `${timestamp}.${nonce}.${digest}.${await android.key.sign(v1)}`;
    await expect(service.verifyProof(token, { proof: old, ...request, body })).rejects.toMatchObject({ code: 'proof_invalid' });
    // Leaving the header out of the call is a bug in the server.
    const { authorization: _, ...forgotten } = { proof: signed, ...request, body };
    await expect(service.verifyProof(token, forgotten as never)).rejects.toMatchObject({ code: 'misconfigured' });
  });

  it('canonicalise hosts', () => {
    expect(canonicalProofHost('API.Example.COM')).toBe('api.example.com');
    expect(canonicalProofHost('api.example.com:443')).toBe('api.example.com');
    expect(canonicalProofHost('api.example.com:80')).toBe('api.example.com');
    expect(canonicalProofHost('api.example.com.')).toBe('api.example.com');
    expect(canonicalProofHost('api.example.com:8443')).toBe('api.example.com:8443');
    expect(canonicalProofHost('[::1]:3000')).toBe('[::1]:3000');
    expect(canonicalProofHost('[::1]:443')).toBe('[::1]');
  });

  it('only accept the hosts in proofHosts when set', async () => {
    const strict = createAppCheck({ ...config, proofHosts: ['API.example.com', 'api.example.com:8443'] });
    const token = await strict.verifyToken(android.token);
    for (const host of [PROOF_HOST, 'api.example.com:8443']) {
      const proof = await makeProof(android.key.sign, { ...request, host });
      await expect(strict.verifyProof(token, { proof, ...target, host })).resolves.toBeUndefined();
    }
    // Signed for another service that shares the token keys, and replayed here with its Host header.
    const foreign = await makeProof(android.key.sign, { ...request, host: 'payments.example.com' });
    await expect(strict.verifyProof(token, { proof: foreign, ...target, host: 'payments.example.com' })).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    // Behind a proxy that rewrites Host, or with no host at all: the list is what counts.
    const proof = await makeProof(android.key.sign, request);
    await expect(strict.verifyProof(token, { proof, ...target, host: 'backend:3000' })).resolves.toBeUndefined();
    await expect(strict.verifyProof(token, { proof, method: target.method, path: target.path, body: 'unchecked', authorization: target.authorization })).resolves.toBeUndefined();
    const url = `http://backend:3000${request.path}`;
    const proxied = () =>
      new Request(url, {
        method: 'POST',
        headers: { 'x-app-check': android.token, 'x-app-check-proof': proof, authorization: request.authorization },
        body: request.body,
      });
    await expect(strict.verifyRequest(proxied())).resolves.toBeDefined();
    // Without the list, verifyRequest takes the original host as an option.
    await expect(service.verifyRequest(proxied())).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(service.verifyRequest(proxied(), { host: PROOF_HOST })).resolves.toBeDefined();
    await expect(service.verifyProof(token, { proof, method: target.method, path: target.path, body: 'unchecked', authorization: target.authorization })).rejects.toMatchObject({
      code: 'proof_invalid',
      message: expect.stringContaining('host is missing'),
    });
    const badPorts = [['api.example.com:0'], ['api.example.com:0443'], ['api.example.com:65536'], ['api.example.com:99999']];
    for (const proofHosts of [[], [''], ['api.example.com/path'], ['*.example.com'], ['x:abc'], [123], [null], 'api.example.com', ...badPorts]) {
      expect(() => createAppCheck({ ...config, proofHosts: proofHosts as string[] })).toThrow(/proofHosts/);
    }
  });

  it('refuse a replayed proof with oneTimeProofs', async () => {
    const once = createAppCheck({ ...config, store: new MemoryStore(() => clock), oneTimeProofs: true });
    const token = await once.verifyToken(android.token);
    const proof = await makeProof(android.key.sign, request);
    const input = { proof, ...request, body: utf8(request.body) };
    await expect(once.verifyProof(token, input)).resolves.toBeUndefined();
    await expect(once.verifyProof(token, input)).rejects.toMatchObject({ code: 'proof_invalid', message: expect.stringContaining('already used') });
    // Concurrent copies: exactly one gets through.
    const copy = { ...input, proof: await makeProof(android.key.sign, request) };
    const results = await Promise.allSettled([once.verifyProof(token, copy), once.verifyProof(token, copy), once.verifyProof(token, copy)]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    // A proof that fails for another reason does not use up its nonce.
    const fresh = await makeProof(android.key.sign, request);
    await expect(once.verifyProof(token, { ...input, proof: fresh, body: utf8('{}') })).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(once.verifyProof(token, { ...input, proof: fresh })).resolves.toBeUndefined();
    // Nonces are per device: another device may happen to pick the same one.
    const iosToken = await once.verifyToken(ios.token);
    const nonce = proof.split('.')[1];
    const iosProof = await makeProof((message) => ios.device.assert(message), { ...request, nonce });
    await expect(once.verifyProof(iosToken, { ...input, proof: iosProof })).resolves.toBeUndefined();
    // Without a store there is nowhere to remember nonces, and without an atomic add
    // concurrent copies would all get through.
    expect(() => createAppCheck({ secret: SECRET, oneTimeProofs: true })).toThrow(/oneTimeProofs requires a store/);
    const memory = new MemoryStore();
    const plain: AppCheckStore = {
      get: (key) => memory.get(key),
      put: (key, value, options) => memory.put(key, value, options),
      delete: (key) => memory.delete(key),
    };
    expect(() => createAppCheck({ ...config, store: plain, oneTimeProofs: true })).toThrow(/implements add/);
  });

  it('remember a nonce for as long as its proof could be accepted', async () => {
    const start = clock;
    try {
      const once = createAppCheck({ ...config, store: new MemoryStore(() => clock), oneTimeProofs: true, clockSkewSeconds: 0 });
      const token = await once.verifyToken(android.token);
      const now = Math.floor(clock / 1000);
      // Stamped at the far edge of the window, so it stays acceptable for 2 × 60 s.
      const proof = await makeProof(android.key.sign, { ...request, timestamp: now + 60 });
      const input = { proof, ...request, body: utf8(request.body) };
      await once.verifyProof(token, input);
      for (const seconds of [60, 119, 120]) {
        clock = (now + seconds) * 1000;
        await expect(once.verifyProof(token, input), `after ${seconds}s`).rejects.toMatchObject({ message: expect.stringContaining('already used') });
      }
      clock = (now + 121) * 1000;
      await expect(once.verifyProof(token, input)).rejects.toMatchObject({ message: expect.stringContaining('window') });
    } finally {
      clock = start;
    }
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
    authorization: request.authorization,
    ...(proof ? { 'x-app-check-proof': proof } : {}),
  });

  it('verifyRequest() checks the proof and leaves the body readable', async () => {
    const proof = await makeProof(android.key.sign, request);
    const ok = new Request(`https://api.example.com${request.path}`, { method: 'POST', headers: headers(android.token, proof), body: request.body });
    await expect(service.verifyRequest(ok)).resolves.toMatchObject({ deviceId: expect.stringMatching(/^android:/) });
    expect(await ok.json()).toEqual({ item: 42 });

    const get = { method: 'GET', path: '/api/me', authorization: request.authorization };
    const iosProof = await makeProof((message) => ios.device.assert(message), get);
    await expect(
      service.verifyRequest(new Request(`https://api.example.com${get.path}`, { headers: headers(ios.token, iosProof) })),
    ).resolves.toMatchObject({ platform: 'ios' });
  });

  it('verifyRequest() rejects missing, foreign and mismatched proofs', async () => {
    const url = `https://api.example.com${request.path}`;
    const proof = await makeProof(android.key.sign, request);
    const send = (token: string, body: string, withProof = true, to = url) =>
      service.verifyRequest(new Request(to, { method: 'POST', headers: headers(token, withProof ? proof : undefined), body }));

    await expect(send(android.token, request.body, false)).rejects.toMatchObject({ code: 'proof_missing', status: 401 });
    await expect(send(android.token, '{"item":43}')).rejects.toMatchObject({ code: 'proof_invalid' });
    await expect(send(ios.token, request.body)).rejects.toMatchObject({ code: 'proof_invalid' });
    // The same request sent on to another service.
    await expect(send(android.token, request.body, true, `https://payments.example.com${request.path}`)).rejects.toMatchObject({
      code: 'proof_invalid',
    });
    await expect(send(android.token, request.body, true, `https://API.example.com:443${request.path}`)).resolves.toBeDefined();
  });

  it('can skip the body comparison for streamed uploads', async () => {
    const upload = { method: 'POST', path: '/upload/blob', body: 'x'.repeat(10_000), authorization: request.authorization };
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

  it('read a body that arrives in a great many chunks', async () => {
    const upload = { ...request, body: 'x'.repeat(130_000) };
    const proof = await makeProof(android.key.sign, upload);
    const trickle = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let sent = 0; sent < upload.body.length; sent++) controller.enqueue(Uint8Array.of(0x78));
        controller.close();
      },
    });
    const init = { method: 'POST', headers: headers(android.token, proof), body: trickle, duplex: 'half' } as RequestInit;
    await expect(service.verifyRequest(new Request(`https://api.example.com${upload.path}`, init))).resolves.toMatchObject({ platform: 'android' });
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
