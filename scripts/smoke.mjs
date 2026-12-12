// Exercises the built package with nothing but the runtime's own WebCrypto, on real
// Apple and Google certificates (ECDSA P-256/P-384, RSA, X.509, CBOR): `node scripts/smoke.mjs`.
import { readFileSync } from 'node:fs';
import {
  APPLE_APP_ATTEST_ROOT_CA_PEM,
  GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM,
  MemoryStore,
  createAppCheck,
  parseCertificate,
  verifyAttestation,
  verifyKeyAttestation,
} from '../dist/index.mjs';

const fixture = (name) => readFileSync(new URL(`../test/fixtures/${name}`, import.meta.url), 'utf8');
const der = (base64) => Uint8Array.from(atob(base64.replace(/-----[A-Z ]+-----|\s/g, '')), (c) => c.charCodeAt(0));
const check = (condition, message) => {
  if (!condition) throw new Error(`smoke: ${message}`);
};

// Token flow: HMAC, SHA-256, routing.
const debugToken = 'smoke-debug-token-smoke-debug-token-0001';
const appCheck = createAppCheck({
  secret: 'smoke-secret-smoke-secret-smoke-secret-01',
  store: new MemoryStore(),
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: { packageName: 'com.example.app', certificateSha256Digests: ['07'.repeat(32)], keyAttestation: { revocationList: false } },
  debugTokens: [debugToken],
});
const challenge = await appCheck.fetch(new Request('https://x/app-check/challenge', { method: 'POST' }));
check(challenge.status === 200, `challenge ${challenge.status}`);
const exchange = await appCheck.handle('debug', { debugToken, platform: 'android' });
check(exchange.status === 200, `debug exchange ${JSON.stringify(exchange.body)}`);
const token = await appCheck.verifyToken(String(exchange.body.token));
check(token.platform === 'android' && token.debug, 'unexpected token');
const apiRequest = { proof: null, method: 'GET', path: '/api/me', body: null, authorization: null };
const checked = await appCheck.check({ ...apiRequest, token: String(exchange.body.token) });
check(checked.verified && checked.caller.debug, 'check');
const logOnly = createAppCheck({ secret: 'smoke-secret-smoke-secret-smoke-secret-01', enforce: false, onEvent: () => {} });
const unverified = await logOnly.check({ ...apiRequest, token: undefined });
check(!unverified.verified && unverified.error.code === 'token_missing', 'log-only check');
check((await appCheck.handle('ios/attest', { keyId: 'AAAA', challenge: 'x', attestation: 'AAAA' })).status === 400, 'bad request');

// ES256 tokens: the issuer holds the private key, a verifier only the public key.
const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pem = async (format, key, label) =>
  `-----BEGIN ${label}-----\n${btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey(format, key))))}\n-----END ${label}-----`;
const es256 = createAppCheck({
  store: new MemoryStore(),
  secret: 'smoke-secret-smoke-secret-smoke-secret-01',
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  tokenKeys: { privateKey: await pem('pkcs8', pair.privateKey, 'PRIVATE KEY') },
  debugTokens: [debugToken],
});
const signed = await es256.handle('debug', { debugToken, platform: 'ios' });
check(signed.status === 200, `ES256 exchange ${JSON.stringify(signed.body)}`);
const verifier = createAppCheck({ tokenKeys: { publicKeys: [await pem('spki', pair.publicKey, 'PUBLIC KEY')] }, debugTokens: [debugToken] });
check((await verifier.verifyToken(String(signed.body.token))).platform === 'ios', 'ES256 verify');

// Apple's published sample attestation against the real App Attest root (P-384, P-256, CBOR).
const sample = JSON.parse(fixture('apple-attestation-sample.json'));
const ios = await verifyAttestation({
  attestation: der(sample.attestation),
  keyId: der(sample.keyId),
  clientDataHash: new TextEncoder().encode(sample.challenge),
  appIds: [`${sample.teamId}.${sample.bundleId}`],
  allowDevelopment: true,
  root: parseCertificate(der(APPLE_APP_ATTEST_ROOT_CA_PEM)),
  nowMs: Date.parse(sample.validAt),
  clockSkewMs: 60_000,
});
check(ios.appId === `${sample.teamId}.${sample.bundleId}`, 'apple sample');

// Real Android chains under both Google roots: RSA (factory) and P-384 (2026 root).
const roots = GOOGLE_HARDWARE_ATTESTATION_ROOTS_PEM.map((pem) => parseCertificate(der(pem)));
for (const name of ['blueline_sdk28_TEE_EC_NONE', 'tegu_sdk36_TEE_EC_2026_ROOT']) {
  const chain = fixture(`android-key-attestation/${name}.pem`).match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g).map(der);
  const validAt = Math.max(...chain.slice(1).map((certificate) => parseCertificate(certificate).notBefore)) + 3_600_000;
  const android = await verifyKeyAttestation({ chain, roots, revokedSerials: new Set(), nowMs: validAt, clockSkewMs: 60_000 });
  check(android.keyDescription.attestationChallenge.length > 0, `android ${name}`);
}

console.log('smoke ok');
