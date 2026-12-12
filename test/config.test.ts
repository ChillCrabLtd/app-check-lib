import { generateKeyPairSync } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckConfig, type AppCheckStore } from '../src/index';
import { TokenService } from '../src/token';
import { EcTokenKeys, HmacTokenKeys } from '../src/token-keys';
import { HmacKeyRing } from '../src/util/crypto';
import { createFakePlayIntegrity, type FakePlayIntegrity } from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0123';
const TEAM = 'ABCDE12345';
const PACKAGE = 'com.example.app';
const DIGEST_HEX = '07'.repeat(32);
const DEBUG_TOKEN = 'debug-token-debug-token-debug-token-0001';

let play: FakePlayIntegrity;
beforeAll(async () => {
  play = await createFakePlayIntegrity();
});

/** A configuration with every section, which each case below spoils in one place. */
function base(): AppCheckConfig {
  return {
    secret: SECRET,
    store: new MemoryStore(),
    ios: { teamId: TEAM, bundleId: PACKAGE },
    android: { packageName: PACKAGE, certificateSha256Digests: [DIGEST_HEX], playIntegrity: { responseKeys: play.responseKeys } },
  };
}

type Edit = (config: Record<string, any>) => unknown;
const keyAttestation: Edit = (config) => {
  delete config.android.playIntegrity;
  config.android.keyAttestation = {};
};

describe('configuration shapes', () => {
  it('are refused as misconfigured, never with a TypeError', () => {
    const memory = new MemoryStore();
    const cases: Array<[string, Edit]> = [
      ['store {}', (config) => (config.store = {})],
      ['store without delete', (config) => (config.store = { get: memory.get.bind(memory), put: memory.put.bind(memory) })],
      ['store.add not a function', (config) => (config.store = { ...methodsOf(memory), add: 'yes' })],
      ['store as a string', (config) => (config.store = 'redis://localhost')],
      ['a store without add, with platforms', (config) => (config.store = methodsOf(memory))],
      ['onEvent', (config) => (config.onEvent = 'log')],
      ['enforce as a string', (config) => (config.enforce = 'false')],
      // Each would turn a check off if a string from an env var counted as true.
      ['allowDevelopment as a string', (config) => (config.ios.allowDevelopment = 'false')],
      ['acceptDevelopmentTokens as a string', (config) => (config.acceptDevelopmentTokens = 'false')],
      ['allowTestResponses as a string', (config) => (config.android.playIntegrity.allowTestResponses = 'false')],
      ['exposeErrorDetails as a string', (config) => (config.exposeErrorDetails = 'false')],
      ['oneTimeChallenges as a string', (config) => (config.oneTimeChallenges = 'true')],
      ['oneTimeProofs as a number', (config) => (config.oneTimeProofs = 1)],
      ['requireLicensed as a string', (config) => (config.android.playIntegrity.requireLicensed = 'true')],
      ['hardwareKey.requireStrongBox as a string', (config) => (config.android.playIntegrity.hardwareKey = { requireStrongBox: 'true' })],
      ['requireRemoteProvisioning as a string', (config) => (keyAttestation(config), (config.android.keyAttestation.requireRemoteProvisioning = 'true'))],
      ['requireStrongBox as a string', (config) => (keyAttestation(config), (config.android.keyAttestation.requireStrongBox = 'true'))],
      ['now', (config) => (config.now = 1_700_000_000_000)],
      ['empty issuer', (config) => (config.issuer = '')],
      ['issuer too long', (config) => (config.issuer = 'x'.repeat(257))],
      ['non-ASCII issuer', (config) => (config.issuer = 'café')],
      ['issuer with a quote', (config) => (config.issuer = 'a"b')],
      ['issuer with a backslash', (config) => (config.issuer = 'a\\b')],
      ['issuer as a number', (config) => (config.issuer = 42)],
      ['debugTokens as a string', (config) => (config.debugTokens = DEBUG_TOKEN)],
      ['debugTokens with a number', (config) => (config.debugTokens = [42])],
      ['ios as true', (config) => (config.ios = true)],
      ['bundleId as a number', (config) => (config.ios.bundleId = 42)],
      ['bundleId list with a number', (config) => (config.ios.bundleId = [PACKAGE, 42])],
      ['bundleId with a space', (config) => (config.ios.bundleId = 'com.example app')],
      ['bundleId too long', (config) => (config.ios.bundleId = 'b'.repeat(256))],
      ['android as a string', (config) => (config.android = 'com.example.app')],
      ['packageName as a number', (config) => (config.android.packageName = 42)],
      ['packageName list with an object', (config) => (config.android.packageName = [PACKAGE, {}])],
      ['packageName too long', (config) => (config.android.packageName = 'p'.repeat(256))],
      ['certificateSha256Digests as a string', (config) => (config.android.certificateSha256Digests = DIGEST_HEX)],
      ['certificateSha256Digests with a number', (config) => (config.android.certificateSha256Digests = [7])],
      ['playIntegrity as true', (config) => (config.android.playIntegrity = true)],
      ['appRecognition as a string', (config) => (config.android.playIntegrity.appRecognition = 'PLAY_RECOGNIZED')],
      ['deviceIntegrity as a string', (config) => (config.android.playIntegrity.deviceIntegrity = 'MEETS_DEVICE_INTEGRITY')],
      ['playProtect as a string', (config) => (config.android.playIntegrity.playProtect = 'NO_ISSUES')],
      ['keyAttestation as true', (config) => (keyAttestation(config), (config.android.keyAttestation = true))],
      [
        'selfSignedBootKeys as a string',
        (config) => (
          keyAttestation(config),
          (config.android.keyAttestation = { bootStates: ['verified', 'self-signed'], selfSignedBootKeys: 'ab'.repeat(32) })
        ),
      ],
    ];
    for (const [name, edit] of cases) {
      const config = base() as Record<string, any>;
      edit(config);
      let thrown: unknown;
      try {
        createAppCheck(config as AppCheckConfig);
      } catch (error) {
        thrown = error;
      }
      expect(thrown, name).toBeInstanceOf(AppCheckError);
      expect(thrown, name).toMatchObject({ code: 'misconfigured' });
    }
    for (const config of [undefined, null, 'secret']) {
      expect(() => createAppCheck(config as never)).toThrow(expect.objectContaining({ code: 'misconfigured' }));
    }
  });

  it('still accept what they always did', () => {
    const memory = new MemoryStore();
    const accepted: Array<[string, Edit]> = [
      ['no store on a service without platforms', (config) => (delete config.ios, delete config.android, delete config.store)],
      ['a store without add on a service without platforms', (config) => (delete config.ios, delete config.android, (config.store = methodsOf(memory)))],
      ['a store without add, with oneTimeChallenges off', (config) => ((config.store = methodsOf(memory)), (config.oneTimeChallenges = false))],
      ['lists from a split env var', (config) => ((config.ios.bundleId = [PACKAGE, '']), (config.debugTokens = ['', ` ${DEBUG_TOKEN} `]))],
      ['the longest issuer', (config) => (config.issuer = `https://${'x'.repeat(238)}/app-check`)],
      [
        'null for unset',
        (config) => {
          for (const option of ['onEvent', 'now', 'issuer', 'debugTokens', 'enforce', 'acceptDevelopmentTokens', 'exposeErrorDetails']) config[option] = null;
          config.ios.allowDevelopment = null;
          for (const option of ['appRecognition', 'deviceIntegrity', 'playProtect']) config.android.playIntegrity[option] = null;
        },
      ],
      ['null boot keys', (config) => (keyAttestation(config), (config.android.keyAttestation.selfSignedBootKeys = null))],
      ['the longest identifiers', (config) => ((config.ios.bundleId = 'b'.repeat(255)), (config.android.packageName = ['p'.repeat(255), PACKAGE]))],
    ];
    for (const [name, edit] of accepted) {
      const config = base() as Record<string, any>;
      edit(config);
      expect(() => createAppCheck(config as AppCheckConfig), name).not.toThrow();
    }
  });
});

describe('token length', () => {
  it('stays within what verifyToken accepts, with the longest issuer and app ID allowed', async () => {
    const { privateKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const issuer = '~'.repeat(256);
    const appId = `${TEAM}.${'b'.repeat(255)}`;
    const now = Math.floor(Date.now() / 1000);
    for (const keys of [new HmacTokenKeys(new HmacKeyRing([SECRET])), new EcTokenKeys({ privateKey })]) {
      const tokens = new TokenService(keys, issuer, 3600, 60, true, true);
      // Every claim at its longest: a device ID and proof key as attestations make them, and both flags.
      const subject = { platform: 'android' as const, appId, deviceId: `android:${'k'.repeat(43)}`, proofKey: 'p'.repeat(87), development: true, debug: true };
      const { token } = await tokens.issue(subject, now);
      expect(token.length).toBeLessThan(1300);
      await expect(tokens.verify(token, now)).resolves.toMatchObject({ appId, deviceId: subject.deviceId, proofKey: subject.proofKey });
    }
  });

  it('is never too long for a token createAppCheck issues', async () => {
    const appCheck = createAppCheck({
      secret: SECRET,
      store: new MemoryStore(),
      issuer: '~'.repeat(256),
      ios: { teamId: TEAM, bundleId: 'b'.repeat(255) },
      debugTokens: [DEBUG_TOKEN],
    });
    const { token } = await appCheck.exchangeDebugToken({ debugToken: DEBUG_TOKEN, platform: 'ios' });
    await expect(appCheck.verifyToken(token)).resolves.toMatchObject({ appId: `${TEAM}.${'b'.repeat(255)}` });
  });
});

function methodsOf(store: MemoryStore): AppCheckStore {
  return { get: store.get.bind(store), put: store.put.bind(store), delete: store.delete.bind(store) };
}
