/// <reference types="vite/client" />
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { evaluateKeyDescription, verifyKeyAttestation } from '../src/android/key-attestation';
import { GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM } from '../src/android/roots';
import { MemoryStore, createAppCheck, type AndroidConfig, type AppCheckConfig, type AppCheckStore, type KeyAttestationConfig, type AppCheckEvent, type VerifiedBootState } from '../src/index';
import { base64Decode, base64Encode, pemToDer, utf8 } from '../src/util/bytes';
import { parseCertificate } from '../src/util/x509';
import { createFakeKeystore, type FakeKeystore } from './helpers';

const files = import.meta.glob<string>('./fixtures/android-key-attestation/*.{pem,json}', {
  query: '?raw',
  import: 'default',
  eager: true,
});
const fixture = (name: string, extension: string) => files[`./fixtures/android-key-attestation/${name}.${extension}`];
const googleRoots = GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM.map((pem) => parseCertificate(pemToDer(pem)));

function loadVector(name: string) {
  const chain = fixture(name, 'pem').match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)!.map(pemToDer);
  const json = fixture(name, 'json').replace(/^\s*\/\/.*$/gm, '');
  // A moment at which every issuing certificate in the chain was valid.
  const issuers = chain.slice(1).map(parseCertificate);
  const validAt = Math.max(...issuers.map((certificate) => certificate.notBefore)) + 3_600_000;
  return { chain, expected: JSON.parse(json), validAt };
}

/** Android config written flat, as in these tests: everything but the shared fields is key attestation policy. */
type FlatAndroidConfig = Omit<AndroidConfig, 'keyAttestation'> & KeyAttestationConfig;
function androidConfig({ packageName, certificateSha256Digests, playIntegrity, ...keyAttestation }: FlatAndroidConfig): AndroidConfig {
  return { packageName, certificateSha256Digests, playIntegrity, keyAttestation };
}

/** Well-formed (raw r||s) but signing nothing: for requests that must fail before the signature is checked. */
const ANY_SIGNATURE = Buffer.alloc(64, 1).toString('base64');

const vectorNames = Object.keys(files)
  .filter((file) => file.endsWith('.pem'))
  .map((file) => file.slice(file.lastIndexOf('/') + 1, -4));

// Chains captured from real devices, from the test data of Google's reference verifier.
describe('real key attestation chains', () => {
  it('cover both Google roots and both provisioning methods', () => {
    expect(vectorNames.length).toBeGreaterThanOrEqual(6);
    expect(googleRoots.map((root) => root.keyAlgorithm)).toEqual(['RSA', 'EC']);
  });

  it.each(vectorNames)('%s verifies against the embedded Google roots', async (name) => {
    const { chain, expected, validAt } = loadVector(name);
    const result = await verifyKeyAttestation({
      chain,
      roots: googleRoots,
      revokedSerials: new Set(),
      nowMs: validAt,
      clockSkewMs: 60_000,
    });
    const description = result.keyDescription;
    const levels: Record<string, string> = { TRUSTED_ENVIRONMENT: 'trusted-environment', STRONG_BOX: 'strongbox', SOFTWARE: 'software' };

    expect(base64Encode(description.attestationChallenge)).toBe(expected.attestationChallenge);
    expect(description.attestationVersion).toBe(Number(expected.attestationVersion));
    expect(description.attestationSecurityLevel).toBe(levels[expected.attestationSecurityLevel]);
    expect(description.keyMintSecurityLevel).toBe(levels[expected.keyMintSecurityLevel]);
    expect(description.hardwareEnforced.rootOfTrust).toMatchObject({
      deviceLocked: expected.hardwareEnforced.rootOfTrust.deviceLocked,
      verifiedBootState: expected.hardwareEnforced.rootOfTrust.verifiedBootState.toLowerCase().replace('_', '-'),
    });
    expect(base64Encode(description.hardwareEnforced.rootOfTrust!.verifiedBootKey)).toBe(
      expected.hardwareEnforced.rootOfTrust.verifiedBootKey,
    );
    expect(description.hardwareEnforced.osPatchLevel).toBe(Number(expected.hardwareEnforced.osPatchLevel));

    const application = expected.softwareEnforced.attestationApplicationId;
    expect(description.softwareEnforced.attestationApplicationId).toEqual({
      packages: application.packages.map((p: { name: string; version: string }) => ({ name: p.name, version: Number(p.version) })),
      signatureDigests: application.signatures.map((digest: string) => base64Decode(digest)),
    });

    // The built-in policy accepts it for the right app and rejects it for any other.
    const policy = {
      challenge: base64Decode(expected.attestationChallenge),
      packageName: application.packages[0].name,
      certificateDigests: [base64Decode(application.signatures[0])],
      bootStates: [description.hardwareEnforced.rootOfTrust!.verifiedBootState],
      requireStrongBox: false,
    };
    expect(evaluateKeyDescription(description, policy)).toBeUndefined();
    expect(evaluateKeyDescription(description, { ...policy, packageName: 'com.evil.clone' })).toMatch(/different package/);
    expect(evaluateKeyDescription(description, { ...policy, certificateDigests: [new Uint8Array(32)] })).toMatch(/not signed/);
    expect(evaluateKeyDescription(description, { ...policy, challenge: utf8('other') })).toMatch(/challenge/);
    // A StrongBox claim needs the chain's word for it: leaving chainSecurityLevel out does not skip that.
    const strongbox = { ...description, attestationSecurityLevel: 'strongbox', keyMintSecurityLevel: 'strongbox' } as const;
    expect(evaluateKeyDescription(strongbox, policy)).toMatch(/StrongBox claim is not backed/);
    expect(evaluateKeyDescription(strongbox, { ...policy, chainSecurityLevel: 'trusted-environment' })).toMatch(/StrongBox claim is not backed/);
    expect(evaluateKeyDescription(strongbox, { ...policy, chainSecurityLevel: 'strongbox' })).toBeUndefined();

    // Importable as the device key.
    await expect(crypto.subtle.importKey('spki', result.publicKey as Uint8Array<ArrayBuffer>, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])).resolves.toBeDefined();
  });

  const base = (vector: ReturnType<typeof loadVector>) => ({
    chain: vector.chain,
    roots: googleRoots,
    revokedSerials: new Set<string>(),
    nowMs: vector.validAt,
    clockSkewMs: 60_000,
  });

  it('classify factory and remotely provisioned keys', async () => {
    expect((await verifyKeyAttestation(base(loadVector('blueline_sdk28_TEE_EC_NONE')))).provisioning).toBe('factory');
    expect((await verifyKeyAttestation(base(loadVector('caiman_sdk36_TEE_EC_RKP')))).provisioning).toBe('remote');
    expect((await verifyKeyAttestation(base(loadVector('tegu_sdk36_TEE_EC_2026_ROOT')))).provisioning).toBe('remote');
  });

  it('keep trusting expired factory certificates but not expired RKP ones', async () => {
    const farFuture = Date.parse('2040-01-01T00:00:00Z');
    await expect(verifyKeyAttestation({ ...base(loadVector('blueline_sdk28_TEE_EC_NONE')), nowMs: farFuture })).resolves.toBeDefined();
    await expect(verifyKeyAttestation({ ...base(loadVector('caiman_sdk36_TEE_EC_RKP')), nowMs: farFuture })).rejects.toThrow(/expired/);
    await expect(verifyKeyAttestation({ ...base(loadVector('caiman_sdk36_TEE_EC_RKP')), nowMs: Date.parse('2015-01-01T00:00:00Z') })).rejects.toThrow(
      /not yet valid/,
    );
  });

  it('reject revoked certificates, listed by hex serial only', async () => {
    const vector = loadVector('akita_sdk34_TEE_EC_NONE');
    for (const index of [0, 1, 2]) {
      const serial = parseCertificate(vector.chain[index]).serialNumber;
      const hex = [...serial].map((b) => b.toString(16).padStart(2, '0')).join('').replace(/^0+/, '');
      await expect(verifyKeyAttestation({ ...base(vector), revokedSerials: new Set([hex]) })).rejects.toThrow(/revoked/);
      // Google's list is hex only: the decimal spelling of a serial is some other certificate's hex serial.
      const decimal = BigInt(`0x${hex}`).toString(10);
      if (decimal !== hex) await expect(verifyKeyAttestation({ ...base(vector), revokedSerials: new Set([decimal]) })).resolves.toBeDefined();
    }
  });

  it('reject chains that are incomplete, spliced or under another root', async () => {
    const pixel = loadVector('tegu_sdk36_TEE_EC_2026_ROOT');
    const other = loadVector('frankel_sdk37_TEE_EC_2026');
    // A chain one certificate short no longer has the shape of either kind of key attestation.
    const withoutIntermediate = [pixel.chain[0], ...pixel.chain.slice(2)];
    await expect(verifyKeyAttestation({ ...base(pixel), chain: withoutIntermediate })).rejects.toThrow(/shape of a key attestation/);
    await expect(verifyKeyAttestation({ ...base(pixel), chain: pixel.chain.slice(1) })).rejects.toThrow(/shape of a key attestation/);
    await expect(verifyKeyAttestation({ ...base(pixel), chain: [other.chain[0], ...pixel.chain.slice(1)] })).rejects.toThrow(
      /issuer does not match|signature is invalid/,
    );
    await expect(verifyKeyAttestation({ ...base(pixel), roots: [googleRoots[0]] })).rejects.toThrow(/Google hardware attestation root/);
    // A second copy of the root would otherwise sit at the top of the chain, as if it were an intermediate.
    const factory = loadVector('blueline_sdk28_TEE_EC_NONE');
    const root = factory.chain[factory.chain.length - 1];
    await expect(verifyKeyAttestation({ ...base(factory), chain: [...factory.chain, root] })).rejects.toThrow(/self-issued certificate below the root/);
    const tampered = pixel.chain.map((certificate) => certificate.slice());
    tampered[0][tampered[0].length - 5] ^= 1;
    await expect(verifyKeyAttestation({ ...base(pixel), chain: tampered })).rejects.toThrow(/signature/);
  });
});

// The same checks end to end, with a locally generated chain whose private keys we hold.
describe('Android key attestation flow', () => {
  const SECRET = 'test-secret-test-secret-test-secret-0123';
  const PACKAGE = 'com.example.app';
  const DIGEST = new Uint8Array(32).fill(7);
  const DIGEST_HEX = '07'.repeat(32);
  /** The verifiedBootKey the fake keystore reports. */
  const BOOT_KEY_HEX = '01'.repeat(32);

  let keystore: FakeKeystore;
  beforeAll(async () => {
    keystore = await createFakeKeystore();
  });

  function setup(android: Partial<FlatAndroidConfig> = {}, overrides: Partial<AppCheckConfig> = {}) {
    let clock = Date.now();
    const store = new MemoryStore(() => clock);
    const appCheck = createAppCheck({
      secret: SECRET,
      store,
      android: androidConfig({
        packageName: PACKAGE,
        certificateSha256Digests: [DIGEST_HEX],
        rootCertificates: [keystore.rootPem],
        revocationList: false,
        ...android,
      }),
      now: () => clock,
      ...overrides,
    });
    return { appCheck, store, advance: (seconds: number) => (clock += seconds * 1000) };
  }
  const challengeOf = async (appCheck: ReturnType<typeof createAppCheck>) => (await appCheck.createChallenge()).challenge;
  const rejected = (reason: string) => ({ code: 'attestation_rejected', status: 403, message: expect.stringContaining(reason) });

  it('registers the attested key and refreshes tokens with its signatures', async () => {
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, packageName: PACKAGE, signatureDigest: DIGEST });

    const attested = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    expect(attested.keyId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const token = await appCheck.verifyToken(attested.token);
    expect(token).toMatchObject({ platform: 'android', appId: PACKAGE, deviceId: `android:${attested.keyId}` });
    expect(token.proofKey).toMatch(/^[A-Za-z0-9_-]{87}$/);

    const next = await challengeOf(appCheck);
    const refreshed = await appCheck.assertAndroid({ keyId: attested.keyId!, challenge: next, signature: await key.sign(next) });
    expect((await appCheck.verifyToken(refreshed.token)).proofKey).toBe(token.proofKey);
  });

  it('registers one key per challenge, even when several arrive at once', async () => {
    const { appCheck, store } = setup();
    const challenge = await challengeOf(appCheck);
    const keys = [await keystore.createKey({ challenge, signatureDigest: DIGEST }), await keystore.createKey({ challenge, signatureDigest: DIGEST })];
    const results = await Promise.allSettled(
      keys.map(async (key) => appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })),
    );
    expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
    expect(results.find((result) => result.status === 'rejected')).toMatchObject({ reason: { code: 'invalid_challenge' } });

    const loser = keys[results.findIndex((result) => result.status === 'rejected')];
    const keyId = Buffer.from(await crypto.subtle.digest('SHA-256', loser.spki as Uint8Array<ArrayBuffer>)).toString('base64url');
    expect(await store.get(`android:${keyId}`)).toBeNull();
    const next = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId, challenge: next, signature: await loser.sign(next) })).rejects.toMatchObject({ code: 'unknown_key' });
  });

  it('keeps the challenge usable when the key cannot be stored', async () => {
    const memory = new MemoryStore();
    let failures = 1;
    const flaky: AppCheckStore = {
      get: (key) => memory.get(key),
      add: (key, value, options) => memory.add(key, value, options),
      delete: (key) => memory.delete(key),
      put: async (key, value, options) => {
        if (key.startsWith('android:') && failures-- > 0) throw new Error('store is down');
        return memory.put(key, value, options);
      },
    };
    const { appCheck } = setup({}, { store: flaky });
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const input = { challenge, certificateChain: key.chain, signature: await key.sign(challenge) };
    await expect(appCheck.attestAndroidKeyAttestation(input)).rejects.toMatchObject({ code: 'internal_error' });
    await expect(appCheck.attestAndroidKeyAttestation(input)).resolves.toBeDefined();
    await expect(appCheck.attestAndroidKeyAttestation(input)).rejects.toMatchObject({ code: 'invalid_challenge' });
  });

  it('accepts factory-provisioned chains with expired attestation certificates, but not expired RKP ones', async () => {
    const factory = await createFakeKeystore({ provisioning: 'factory', attestationCertificateExpired: true });
    const remote = await createFakeKeystore({ provisioning: 'remote', attestationCertificateExpired: true });
    for (const [source, outcome] of [[factory, 'accept'], [remote, 'reject']] as const) {
      const { appCheck } = setup({ rootCertificates: [source.rootPem] });
      const challenge = await challengeOf(appCheck);
      const key = await source.createKey({ challenge, signatureDigest: DIGEST });
      const attempt = appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
      if (outcome === 'accept') await expect(attempt).resolves.toBeDefined();
      else await expect(attempt).rejects.toMatchObject(rejected('expired'));
    }
  });

  it('applies the device and app policy', async () => {
    const cases: Array<[Partial<Parameters<FakeKeystore['createKey']>[0]>, string]> = [
      [{ packageName: 'com.evil.clone' }, 'different package'],
      [{ signatureDigest: new Uint8Array(32).fill(9) }, 'not signed with an accepted certificate'],
      [{ bootState: 2, deviceLocked: false }, 'verified boot state is unverified'],
      [{ bootState: 1 }, 'verified boot state is self-signed'],
      [{ bootState: 0, deviceLocked: false }, 'bootloader is unlocked'],
      [{ securityLevel: 0 }, 'not hardware-backed'],
      [{ origin: 2 }, 'not generated in secure hardware'],
    ];
    for (const [keyOptions, reason] of cases) {
      const { appCheck } = setup();
      const challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST, ...keyOptions });
      await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected(reason));
    }
  });

  it('lets the policy be relaxed or tightened', async () => {
    const custom = setup({ bootStates: ['verified', 'self-signed'], selfSignedBootKeys: [BOOT_KEY_HEX] });
    let challenge = await challengeOf(custom.appCheck);
    let key = await keystore.createKey({ challenge, signatureDigest: DIGEST, bootState: 1 });
    await expect(custom.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).resolves.toBeDefined();

    const strongboxKeystore = await createFakeKeystore({ chainSecurityLevel: 'StrongBox' });
    const strongbox = setup({ requireStrongBox: true, rootCertificates: [strongboxKeystore.rootPem, keystore.rootPem] });
    challenge = await challengeOf(strongbox.appCheck);
    key = await strongboxKeystore.createKey({ challenge, signatureDigest: DIGEST, securityLevel: 1 });
    await expect(strongbox.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('security level'));
    key = await keystore.createKey({ challenge, signatureDigest: DIGEST, securityLevel: 1 });
    await expect(strongbox.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('StrongBox'));
    key = await strongboxKeystore.createKey({ challenge, signatureDigest: DIGEST, securityLevel: 2 });
    await expect(strongbox.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).resolves.toBeDefined();

    const patched = setup({ checkAttestation: (description) => (description.hardwareEnforced.osPatchLevel ?? 0) >= 202701 });
    challenge = await challengeOf(patched.appCheck);
    key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    await expect(patched.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('checkAttestation'));

    // Throwing is a rejection too, not a server error.
    const throwing = setup({
      checkAttestation: () => {
        throw new Error('security patch too old');
      },
    });
    challenge = await challengeOf(throwing.appCheck);
    key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    await expect(throwing.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(
      rejected('security patch too old'),
    );
    expect(await throwing.appCheck.handle('android/key-attestation', { challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).toMatchObject({
      status: 403,
      body: { error: { code: 'attestation_rejected' } },
    });
  });

  it('holds registered keys to a policy tightened after their attestation', async () => {
    const OTHER_DIGEST_HEX = '09'.repeat(32);
    const strongboxKeystore = await createFakeKeystore({ chainSecurityLevel: 'StrongBox' });
    const roots = [keystore.rootPem, strongboxKeystore.rootPem];
    const relaxed = { bootStates: ['verified', 'self-signed'] as VerifiedBootState[], selfSignedBootKeys: [BOOT_KEY_HEX] };
    const { appCheck, store } = setup({ certificateSha256Digests: [DIGEST_HEX, OTHER_DIGEST_HEX], rootCertificates: roots, ...relaxed });
    // The same store and secret under a different policy, as after a redeploy.
    const redeployed = (android: Partial<FlatAndroidConfig>) =>
      createAppCheck({
        secret: SECRET,
        store,
        android: androidConfig({
          packageName: PACKAGE,
          certificateSha256Digests: [DIGEST_HEX, OTHER_DIGEST_HEX],
          ...relaxed,
          rootCertificates: roots,
          revocationList: false,
          ...android,
        }),
      });
    const register = async (keyOptions: Partial<Parameters<FakeKeystore['createKey']>[0]> = {}, source = keystore) => {
      const challenge = await challengeOf(appCheck);
      const key = await source.createKey({ challenge, signatureDigest: DIGEST, ...keyOptions });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
      return async (service: ReturnType<typeof createAppCheck>) => {
        const next = await challengeOf(service);
        return service.assertAndroid({ keyId: keyId!, challenge: next, signature: await key.sign(next) });
      };
    };
    const drifted = (reason: string) => ({ code: 'reattestation_required', status: 401, message: expect.stringContaining(reason) });

    const locked = await register();
    const selfSigned = await register({ bootState: 1 });
    const tee = await register({ securityLevel: 1 });
    await expect(locked(redeployed({}))).resolves.toBeDefined();

    // The signing certificate the key was attested with is withdrawn.
    await expect(locked(redeployed({ certificateSha256Digests: [OTHER_DIGEST_HEX] }))).rejects.toMatchObject(
      drifted('signing certificate'),
    );
    // Self-signed boot images are no longer accepted.
    await expect(selfSigned(redeployed({ bootStates: ['verified'] }))).rejects.toMatchObject(drifted('boot state self-signed'));
    // The self-signed OS's signing key is withdrawn.
    await expect(selfSigned(redeployed({ selfSignedBootKeys: ['ab'.repeat(32)] }))).rejects.toMatchObject(drifted('boot key'));
    // A StrongBox key stays acceptable when StrongBox becomes mandatory.
    const strongboxKey = await register({ securityLevel: 2 }, strongboxKeystore);
    await expect(strongboxKey(redeployed({ requireStrongBox: true }))).resolves.toBeDefined();
    await expect(locked(redeployed({ bootStates: ['verified'] }))).resolves.toBeDefined();
    // StrongBox becomes mandatory.
    await expect(tee(redeployed({ requireStrongBox: true }))).rejects.toMatchObject(drifted('StrongBox'));

    // A record without the attested policy fields cannot be checked, so it is re-attested.
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    const { pk, at, app } = JSON.parse((await store.get(`android:${keyId}`))!);
    await store.put(`android:${keyId}`, JSON.stringify({ pk, at, app }));
    const next = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge: next, signature: await key.sign(next) })).rejects.toMatchObject(
      drifted('policy fields'),
    );
  });

  it('can require Remote Key Provisioning, for new and registered keys', async () => {
    const factory = await createFakeKeystore({ provisioning: 'factory' });
    const strict = setup({ rootCertificates: [factory.rootPem, keystore.rootPem], requireRemoteProvisioning: true });
    let challenge = await challengeOf(strict.appCheck);
    const leakedKeybox = await factory.createKey({ challenge, signatureDigest: DIGEST });
    await expect(strict.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: leakedKeybox.chain, signature: await leakedKeybox.sign(challenge) })).rejects.toMatchObject(
      rejected('factory-provisioned'),
    );
    const rkp = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    await expect(strict.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: rkp.chain, signature: await rkp.sign(challenge) })).resolves.toBeDefined();

    // A factory key registered before the option was turned on must attest again.
    const lenient = setup({ rootCertificates: [factory.rootPem] });
    challenge = await challengeOf(lenient.appCheck);
    const key = await factory.createKey({ challenge, signatureDigest: DIGEST });
    const { keyId } = await lenient.appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    const tightened = createAppCheck({
      secret: SECRET,
      store: lenient.store,
      android: androidConfig({
        packageName: PACKAGE,
        certificateSha256Digests: [DIGEST_HEX],
        rootCertificates: [factory.rootPem],
        revocationList: false,
        requireRemoteProvisioning: true,
      }),
    });
    const next = await challengeOf(tightened);
    await expect(tightened.assertAndroid({ keyId: keyId!, challenge: next, signature: await key.sign(next) })).rejects.toMatchObject({
      code: 'reattestation_required',
      message: expect.stringContaining('Remote Key Provisioning'),
    });
  });

  it('can require a minimum security patch level, for new and registered keys', async () => {
    expect(() => setup({ minPatchLevel: 20250101 })).toThrow(/minPatchLevel/);
    expect(() => setup({ minPatchLevel: 202513 })).toThrow(/minPatchLevel/);

    const { appCheck, store } = setup({ minPatchLevel: 202601 });
    let challenge = await challengeOf(appCheck);
    const old = await keystore.createKey({ challenge, signatureDigest: DIGEST, patchLevel: 202412 });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: old.chain, signature: await old.sign(challenge) })).rejects.toMatchObject(rejected('202412 is too old'));
    const current = await keystore.createKey({ challenge, signatureDigest: DIGEST, patchLevel: 202602 });
    const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: current.chain, signature: await current.sign(challenge) });

    const raised = createAppCheck({
      secret: SECRET,
      store,
      android: androidConfig({
        packageName: PACKAGE,
        certificateSha256Digests: [DIGEST_HEX],
        rootCertificates: [keystore.rootPem],
        revocationList: false,
        minPatchLevel: 202606,
      }),
    });
    challenge = await challengeOf(raised);
    await expect(raised.assertAndroid({ keyId: keyId!, challenge, signature: await current.sign(challenge) })).rejects.toMatchObject({
      code: 'reattestation_required',
      message: expect.stringContaining('patch level 202602'),
    });
    challenge = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await current.sign(challenge) })).resolves.toBeDefined();
  });

  it('tells checkAttestation how the device was provisioned', async () => {
    const seen: unknown[] = [];
    const { appCheck } = setup({
      checkAttestation: (_description, context) => {
        seen.push(context);
        return true;
      },
    });
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    expect(seen).toEqual([{ packageName: PACKAGE, provisioning: 'remote', chainSerials: key.serials.map((serial) => serial.replace(/^0+/, '')) }]);
  });

  it('only accepts a self-signed OS whose boot key is listed', async () => {
    expect(() => setup({ bootStates: ['verified', 'self-signed'] })).toThrow(/selfSignedBootKeys/);
    expect(() => setup({ bootStates: ['self-signed'], selfSignedBootKeys: ['nope'] })).toThrow(/selfSignedBootKeys/);
    // Anyone can build and sign an OS that names your app; only known OS keys count.
    const { appCheck } = setup({ bootStates: ['verified', 'self-signed'], selfSignedBootKeys: ['ab'.repeat(32)] });
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST, bootState: 1 });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('boot key'));
  });

  it('requires consistent security levels', async () => {
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST, securityLevel: 1, keyMintSecurityLevel: 2 });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('levels differ'));
    // A TEE chain cannot carry a StrongBox key, whatever the extension says.
    const forged = await keystore.createKey({ challenge, signatureDigest: DIGEST, securityLevel: 2 });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: forged.chain, signature: await forged.sign(challenge) })).rejects.toMatchObject(rejected('not backed'));
  });

  it('reads YYYYMMDD patch levels as YYYYMM', async () => {
    const { appCheck } = setup({ minPatchLevel: 202502 });
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST, patchLevel: 20250105 });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(rejected('202501 is too old'));
  });

  it('rejects a key generated for another challenge', async () => {
    const { appCheck } = setup();
    const key = await keystore.createKey({ challenge: await challengeOf(appCheck), signatureDigest: DIGEST });
    await expect(
      appCheck.attestAndroidKeyAttestation({ challenge: await challengeOf(appCheck), certificateChain: key.chain, signature: ANY_SIGNATURE }),
    ).rejects.toMatchObject(rejected('challenge does not match'));
  });

  it('rejects a certificate issued by an attested key (chain extension)', async () => {
    // The attacker owns a genuinely attested key from a rooted device and uses it to sign
    // a certificate claiming a locked device and our app. Tried with both kinds of chain.
    // Two rules stand in the way, either one enough: the chain is one certificate longer
    // than a key attestation, and the attested key's certificate is no longer the leaf.
    for (const provisioning of ['factory', 'remote'] as const) {
      const source = await createFakeKeystore({ provisioning });
      const { appCheck } = setup({ rootCertificates: [source.rootPem] });
      const challenge = await challengeOf(appCheck);
      const key = await source.createKey({ challenge, packageName: 'com.attacker', bootState: 2, deviceLocked: false });
      const forged = await key.forgeChild({ challenge, packageName: PACKAGE, signatureDigest: DIGEST });
      await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: forged, signature: ANY_SIGNATURE })).rejects.toMatchObject({
        code: 'attestation_rejected',
        message: expect.stringMatching(/shape of a key attestation|attestation extension found outside the leaf/),
      });
    }
  });

  it('rejects chains under an unknown root', async () => {
    const other = await createFakeKeystore();
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await other.createKey({ challenge, signatureDigest: DIGEST });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).rejects.toMatchObject(
      rejected('Google hardware attestation root'),
    );
  });

  describe('revocation list', () => {
    function statusServer(entries: Record<string, { status: string }>) {
      const state = { calls: 0, fail: false, entries };
      const fetcher = (async () => {
        state.calls++;
        if (state.fail) return new Response('unavailable', { status: 503 });
        return Response.json({ entries: state.entries }, { headers: { 'cache-control': 'public, max-age=86400' } });
      }) as unknown as typeof fetch;
      return { state, fetcher };
    }
    async function attempt(appCheck: ReturnType<typeof createAppCheck>, serialToRevoke?: (serials: string[]) => void) {
      const challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      serialToRevoke?.(key.serials);
      return appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    }

    it('is fetched once a day and shared through the store', async () => {
      const { state, fetcher } = statusServer({});
      const { appCheck, store, advance } = setup({ revocationList: { fetch: fetcher } });
      for (let i = 0; i < 3; i++) await attempt(appCheck);
      expect(state.calls).toBe(1);

      // Another instance with the same store does not fetch at all.
      const second = createAppCheck({
        secret: SECRET,
        store,
        android: androidConfig({
          packageName: PACKAGE,
          certificateSha256Digests: [DIGEST_HEX],
          rootCertificates: [keystore.rootPem],
          revocationList: { fetch: fetcher },
        }),
      });
      await attempt(second);
      expect(state.calls).toBe(1);

      advance(86_401);
      await attempt(appCheck);
      expect(state.calls).toBe(2);
    });

    it('blocks revoked attestation keys', async () => {
      const { state, fetcher } = statusServer({ a03: { status: 'REVOKED' } });
      const { appCheck } = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(appCheck)).rejects.toMatchObject(rejected('revoked'));
      state.entries = { a03: { status: 'SUSPENDED' } }; // suspended counts too, in a fresh service
      const fresh = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(fresh.appCheck)).rejects.toMatchObject(rejected('revoked'));
      state.entries = { [String(0x0a03)]: { status: 'REVOKED' } }; // a decimal spelling names another certificate
      const decimal = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(decimal.appCheck)).resolves.toBeDefined();
      state.entries = { '0A03': { status: 'REVOKED' } }; // however the list happens to spell it
      const padded = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(padded.appCheck)).rejects.toMatchObject(rejected('revoked'));
    });

    it('revokes registered keys whose attestation key is revoked later', async () => {
      const { state, fetcher } = statusServer({});
      const events: AppCheckEvent[] = [];
      const { appCheck, store, advance } = setup({ revocationList: { fetch: fetcher } }, { onEvent: (event) => events.push(event) });
      let challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).resolves.toBeDefined();
      expect(state.calls).toBe(1); // the refresh reused the cached list

      // Google revokes the device's attestation key (a leaked keybox, say); the list is refreshed a day later.
      state.entries = { a03: { status: 'REVOKED' } };
      advance(86_401);
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
        code: 'reattestation_required',
        message: expect.stringContaining('revoked'),
      });
      expect(await store.get(`android:${keyId}`)).toBeNull();
      expect(state.calls).toBe(2);
    });

    it('re-attests keys registered without certificate serials', async () => {
      const { fetcher } = statusServer({});
      const { appCheck, store } = setup({ revocationList: { fetch: fetcher } });
      let challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
      const { rv: _, ...older } = JSON.parse((await store.get(`android:${keyId}`))!);
      await store.put(`android:${keyId}`, JSON.stringify(older));
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
        code: 'reattestation_required',
        message: expect.stringContaining('serials'),
      });
    });

    it('counts the Age of a cached copy, and downloads once while a download is under way', async () => {
      let calls = 0;
      let release: () => void = () => undefined;
      let gate: Promise<void> | undefined;
      const fetcher = (async () => {
        calls++;
        await gate;
        return Response.json({ entries: {} }, { headers: { 'cache-control': 'max-age=86400', age: '82800' } });
      }) as unknown as typeof fetch;
      const { appCheck, advance } = setup({ revocationList: { fetch: fetcher } });
      await attempt(appCheck);
      expect(calls).toBe(1);
      advance(3601); // max-age minus age: one hour, not a day
      gate = new Promise((resolve) => (release = resolve));
      const concurrent = Promise.all(Array.from({ length: 10 }, () => attempt(appCheck)));
      await new Promise((resolve) => setTimeout(resolve, 50));
      release();
      await concurrent;
      expect(calls).toBe(2);
    });

    it('refuses a list that is not one, and reads max-age however it is spelt', async () => {
      for (const body of [{ entries: ['a03'] }, { entries: 'a03' }, {}, null, []]) {
        const { appCheck } = setup({ revocationList: { fetch: (async () => Response.json(body)) as unknown as typeof fetch } });
        await expect(attempt(appCheck)).rejects.toMatchObject({ code: 'provider_unavailable' });
      }
      let calls = 0;
      const fetcher = (async () => {
        calls++;
        return Response.json({ entries: {} }, { headers: { 'cache-control': 'public, x-max-age=7200,Max-Age=3600' } });
      }) as unknown as typeof fetch;
      const { appCheck, advance } = setup({ revocationList: { fetch: fetcher } });
      await attempt(appCheck);
      advance(3599);
      await attempt(appCheck);
      expect(calls).toBe(1);
      advance(2);
      await attempt(appCheck);
      expect(calls).toBe(2);
    });

    it('downloads once for concurrent requests that have no copy yet', async () => {
      for (const fail of [false, true]) {
        let calls = 0;
        let release: () => void = () => undefined;
        const gate = new Promise<void>((resolve) => (release = resolve));
        const fetcher = (async () => {
          calls++;
          await gate; // every request arrives while the first download is under way
          return fail ? new Response('unavailable', { status: 503 }) : Response.json({ entries: {} });
        }) as unknown as typeof fetch;
        const { appCheck } = setup({ revocationList: { fetch: fetcher } });
        const concurrent = Promise.allSettled(Array.from({ length: 10 }, () => attempt(appCheck)));
        await new Promise((resolve) => setTimeout(resolve, 50));
        release();
        const results = await concurrent;
        expect(calls).toBe(1);
        // When that one download fails, each of them is refused.
        for (const result of results) {
          expect(result).toMatchObject(fail ? { status: 'rejected', reason: { code: 'provider_unavailable' } } : { status: 'fulfilled' });
        }
      }
    });

    it('recovers from a download that never settles, and backs off when it has no copy', async () => {
      let calls = 0;
      let hang = true;
      const fetcher = (async () => {
        calls++;
        if (hang) return new Promise<never>(() => undefined); // a cancelled request: never settles
        return Response.json({ entries: { a03: { status: 'REVOKED' } } }, { headers: { 'cache-control': 'max-age=86400' } });
      }) as unknown as typeof fetch;
      const { state, fetcher: working } = statusServer({});
      const { appCheck, store, advance } = setup({ revocationList: { fetch: (async (...args: Parameters<typeof fetch>) => (calls === 0 ? working(...args) : fetcher(...args))) as typeof fetch } });
      await attempt(appCheck); // first copy from the working server
      expect(state.calls).toBe(1);
      calls = 1;
      advance(86_401 + 900);
      void attempt(appCheck).catch(() => undefined); // starts a download that never settles
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(calls).toBe(2);
      hang = false;
      advance(30); // the stuck download is no longer trusted to finish
      await expect(attempt(appCheck)).rejects.toMatchObject(rejected('revoked'));
      expect(calls).toBe(3);

      // Without any copy, a failure is not retried on every request.
      const failing = statusServer({});
      failing.state.fail = true;
      await store.delete('android-attestation-status');
      const cold = setup({ revocationList: { fetch: failing.fetcher } });
      for (let i = 0; i < 3; i++) await expect(attempt(cold.appCheck)).rejects.toMatchObject({ code: 'provider_unavailable' });
      expect(failing.state.calls).toBe(1);
      cold.advance(301);
      await expect(attempt(cold.appCheck)).rejects.toMatchObject({ code: 'provider_unavailable' });
      expect(failing.state.calls).toBe(2);
    });

    it('keeps nobody waiting for a download that never settles when there is no copy', async () => {
      let calls = 0;
      const fetcher = (async () => {
        calls++;
        return new Promise<never>(() => undefined);
      }) as unknown as typeof fetch;
      const { appCheck } = setup({ revocationList: { fetch: fetcher } });
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      try {
        // The second request waits for the download the first one started.
        const outcomes = Promise.allSettled([attempt(appCheck), attempt(appCheck)]);
        while (vi.getTimerCount() < 2) await new Promise((resolve) => setImmediate(resolve));
        expect(calls).toBe(1);
        await vi.advanceTimersByTimeAsync(16_000);
        for (const outcome of await outcomes) expect(outcome).toMatchObject({ status: 'rejected', reason: { code: 'provider_unavailable' } });
      } finally {
        vi.useRealTimers();
      }
    });

    it('does not hold up refreshes when the list is unreachable, but reports a stale one', async () => {
      const { state, fetcher } = statusServer({});
      const events: AppCheckEvent[] = [];
      const { appCheck, store, advance } = setup({ revocationList: { fetch: fetcher } }, { onEvent: (event) => events.push(event) });
      let challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });

      // Google is unreachable for four days.
      state.fail = true;
      advance(4 * 86_400);
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).resolves.toBeDefined();
      expect(events.at(-1)).toMatchObject({ ok: true, warning: expect.stringContaining('could not be refreshed') });

      // A fresh instance with no copy at all still refreshes registered keys, and says so.
      await store.delete('android-attestation-status');
      const cold = createAppCheck({
        secret: SECRET,
        store,
        android: androidConfig({ packageName: PACKAGE, certificateSha256Digests: [DIGEST_HEX], rootCertificates: [keystore.rootPem], revocationList: { fetch: fetcher } }),
        onEvent: (event) => events.push(event),
      });
      challenge = await challengeOf(cold);
      await expect(cold.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).resolves.toBeDefined();
      expect(events.at(-1)).toMatchObject({ ok: true, warning: expect.stringContaining('unavailable') });
    });

    it('refuses new attestations once the last copy is 14 days old', async () => {
      const { state, fetcher } = statusServer({});
      const events: AppCheckEvent[] = [];
      const { appCheck, advance } = setup({ revocationList: { fetch: fetcher } }, { onEvent: (event) => events.push(event) });
      let challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });

      state.fail = true;
      advance(13 * 86_400);
      await expect(attempt(appCheck)).resolves.toBeDefined();
      advance(2 * 86_400);
      await expect(attempt(appCheck)).rejects.toMatchObject({ code: 'provider_unavailable', status: 503 });
      // Registered keys keep refreshing against the last copy, and say so.
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).resolves.toBeDefined();
      expect(events.at(-1)).toMatchObject({ ok: true, warning: expect.stringContaining('could not be refreshed') });

      state.fail = false;
      advance(301);
      await expect(attempt(appCheck)).resolves.toBeDefined();
    });

    it('keeps applying the revocations in the last copy to refreshes, however old it is', async () => {
      const { state, fetcher } = statusServer({});
      const { appCheck, advance } = setup({ revocationList: { fetch: fetcher } });
      let challenge = await challengeOf(appCheck);
      const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
      const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });

      // The next list revokes the device's attestation key; then Google is unreachable for weeks.
      state.entries = { a03: { status: 'REVOKED' } };
      advance(86_401);
      await expect(attempt(appCheck)).rejects.toMatchObject(rejected('revoked'));
      state.fail = true;
      advance(15 * 86_400);
      challenge = await challengeOf(appCheck);
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
        code: 'reattestation_required',
        message: expect.stringContaining('revoked'),
      });
    });

    it('fails closed without any copy, and keeps using the last copy when a refresh fails', async () => {
      const { state, fetcher } = statusServer({ a03: { status: 'REVOKED' } });
      state.fail = true;
      const cold = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(cold.appCheck)).rejects.toMatchObject({ code: 'provider_unavailable', status: 503 });

      state.fail = false;
      const warm = setup({ revocationList: { fetch: fetcher } });
      await expect(attempt(warm.appCheck)).rejects.toMatchObject(rejected('revoked'));
      state.fail = true;
      warm.advance(2 * 86_400);
      await expect(attempt(warm.appCheck)).rejects.toMatchObject(rejected('revoked'));
    });
  });

  it('requires a new attestation after reattestAfterSeconds', async () => {
    const { appCheck, store, advance } = setup({ reattestAfterSeconds: 1000 });
    let challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    const record = await store.get(`android:${keyId}`);

    advance(999);
    challenge = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).resolves.toBeDefined();

    advance(2);
    challenge = await challengeOf(appCheck);
    // The record has expired from the store by now...
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
      code: 'unknown_key',
      status: 401,
    });
    // ...and a store that keeps records past their TTL changes nothing.
    await store.put(`android:${keyId}`, record!);
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
      code: 'reattestation_required',
      status: 401,
    });
    // Nor does a record that no longer says when its key was attested.
    for (const at of [undefined, 'yesterday', {}]) {
      await store.put(`android:${keyId}`, JSON.stringify({ ...JSON.parse(record!), at }));
      await expect(appCheck.assertAndroid({ keyId: keyId!, challenge, signature: await key.sign(challenge) })).rejects.toMatchObject({
        code: 'reattestation_required',
        message: expect.stringContaining('due for a new attestation'),
      });
    }

    // The app attests a fresh key and carries on.
    const fresh = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const again = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: fresh.chain, signature: await fresh.sign(challenge) });
    const next = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId: again.keyId!, challenge: next, signature: await fresh.sign(next) })).resolves.toBeDefined();
  });

  it('requires the attested key to sign the challenge', async () => {
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const other = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    // A certificate chain is public: whoever copies one cannot register a key they do not hold.
    await expect(
      appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await other.sign(challenge) }),
    ).rejects.toMatchObject(rejected('signature does not match the attested key'));
    await expect(
      appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(`${challenge}x`) }),
    ).rejects.toMatchObject(rejected('signature does not match'));
    expect(await appCheck.handle('android/key-attestation', { challenge, certificateChain: key.chain })).toMatchObject({
      status: 400,
      body: { error: { code: 'invalid_request' } },
    });
    // Failed attempts leave the challenge usable.
    await expect(
      appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) }),
    ).resolves.toBeDefined();
  });

  it('rejects signatures from another key, for another challenge, or malformed', async () => {
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const intruder = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    const { keyId } = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });

    const next = await challengeOf(appCheck);
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge: next, signature: await intruder.sign(next) })).rejects.toMatchObject({
      code: 'assertion_rejected',
    });
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge: next, signature: await key.sign(challenge) })).rejects.toMatchObject({
      code: 'assertion_rejected',
    });
    await expect(appCheck.assertAndroid({ keyId: keyId!, challenge: next, signature: 'AAAA' })).rejects.toMatchObject({
      code: 'invalid_request',
    });
    await expect(
      appCheck.assertAndroid({ keyId: base64Encode(new Uint8Array(32)), challenge: next, signature: await key.sign(next) }),
    ).rejects.toMatchObject({ code: 'unknown_key' });
  });

  it('supports several package names', async () => {
    // One challenge for several attempts, to compare their outcomes.
    const { appCheck } = setup({ packageName: [PACKAGE, 'com.example.app.beta'] }, { oneTimeChallenges: false });
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, packageName: 'com.example.app.beta', signatureDigest: DIGEST });
    // The attestation says which package made the key; the client does not have to.
    const result = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge) });
    expect((await appCheck.verifyToken(result.token)).appId).toBe('com.example.app.beta');
    const named = await appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge), packageName: 'com.example.app.beta' });
    expect((await appCheck.verifyToken(named.token)).appId).toBe('com.example.app.beta');
    // A package the client does name must be the one that created the key, and a configured one.
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge), packageName: PACKAGE })).rejects.toMatchObject(
      rejected('different package'),
    );
    const foreign = await keystore.createKey({ challenge, packageName: 'com.evil.clone', signatureDigest: DIGEST });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: foreign.chain, signature: await foreign.sign(challenge) })).rejects.toMatchObject(
      rejected('different package'),
    );
    await expect(
      appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: key.chain, signature: await key.sign(challenge), packageName: 'com.evil' }),
    ).rejects.toMatchObject({ code: 'invalid_request' });
  });

  it('validates the request shape', async () => {
    const { appCheck } = setup();
    const challenge = await challengeOf(appCheck);
    const key = await keystore.createKey({ challenge, signatureDigest: DIGEST });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: ['AAAA'], signature: ANY_SIGNATURE })).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(appCheck.attestAndroidKeyAttestation({ challenge, certificateChain: ['AAAA', 'AAAA'], signature: ANY_SIGNATURE })).rejects.toMatchObject(rejected('malformed'));

    expect(await appCheck.handle('android/key-attestation', { challenge, certificateChain: 'nope' })).toMatchObject({ status: 400 });
    expect(await appCheck.handle('android/key-attestation', { challenge })).toMatchObject({ status: 400 });
    expect(await appCheck.handle('android/key-attestation', { challenge, certificateChain: key.chain, signature: await key.sign(challenge) })).toMatchObject({
      status: 200,
      body: { keyId: expect.any(String) },
    });
  });

  it('must be configured with signing certificate digests and a store', () => {
    const android = { packageName: PACKAGE, certificateSha256Digests: [DIGEST_HEX] };
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: androidConfig({ ...android, certificateSha256Digests: [] }) })).toThrow(
      /certificateSha256Digests/,
    );
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: androidConfig({ ...android, certificateSha256Digests: ['nope'] }) })).toThrow(
      /SHA-256 digests/,
    );
    expect(() => createAppCheck({ secret: SECRET, android: androidConfig(android) })).toThrow(/store/);
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: androidConfig({ ...android, rootCertificates: ['nope'] }) })).toThrow(
      /rootCertificates/,
    );
    const misconfigured = (keyAttestation: KeyAttestationConfig, message: RegExp) =>
      expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: { ...android, keyAttestation } })).toThrow(
        expect.objectContaining({ code: 'misconfigured', message: expect.stringMatching(message) }),
      );
    misconfigured({ bootStates: ['verifed' as never] }, /bootStates accepts verified, self-signed, unverified$/);
    misconfigured({ bootStates: ['verified', 'failed'] }, /bootStates accepts verified, self-signed, unverified$/);
    misconfigured({ bootStates: [] }, /bootStates/);
    misconfigured({ bootStates: 'verified' as never }, /bootStates/);
    misconfigured({ revocationList: { url: 'nope' } }, /revocationList\.url/);
    misconfigured({ revocationList: { url: 'file:///etc/status.json' } }, /revocationList\.url/);
    misconfigured({ revocationList: { url: 'http://status.example/list' } }, /revocationList\.url must be an https URL/);
    misconfigured({ revocationList: { fetch: 'fetch' as never } }, /revocationList\.fetch/);
    expect(() =>
      createAppCheck({ secret: SECRET, store: new MemoryStore(), android: { ...android, keyAttestation: { revocationList: { url: 'https://status.example/list' } } } }),
    ).not.toThrow();
    // With the defaults, the real Google roots and status list are used.
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: androidConfig(android) })).not.toThrow();
    // Exactly one flow: neither, or both, is refused.
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android })).toThrow(/exactly one of playIntegrity and keyAttestation/);
    const playIntegrity = { responseKeys: { decryptionKey: 'AAAA', verificationKey: 'AAAA' } };
    expect(() => createAppCheck({ secret: SECRET, store: new MemoryStore(), android: { ...androidConfig(android), playIntegrity } })).toThrow(
      /exactly one of playIntegrity and keyAttestation/,
    );
  });
});
