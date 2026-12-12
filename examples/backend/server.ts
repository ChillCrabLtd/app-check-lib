// Example backend: `npm run example:backend` from the repository root (builds the
// library, then runs this file with Node's built-in TypeScript support), with the
// settings below in the environment or in examples/backend/.env (see .env.example).

import { readFileSync } from 'node:fs';
import { MemoryStore, createAppCheck, type AndroidConfig, type IosConfig, type PlayIntegrityConfig } from '@chillcrab/app-check';
import { createAppServer } from './app.ts';

const env = process.env;
const list = (value: string | undefined): string[] => (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
const production = env.NODE_ENV === 'production';

if (!env.APP_CHECK_SECRET) {
  console.error('Set APP_CHECK_SECRET to a random string of at least 32 characters, e.g. `openssl rand -base64 48`.');
  process.exit(1);
}

// iOS: App Attest.
const ios: IosConfig | undefined = env.IOS_TEAM_ID
  ? {
      teamId: env.IOS_TEAM_ID,
      bundleId: list(env.IOS_BUNDLE_ID),
      // Builds run from Xcode use App Attest's development environment.
      allowDevelopment: !production,
    }
  : undefined;

// Android attests through exactly one flow, ANDROID_ATTESTATION. Play Integrity, the standard
// one, decodes locally with the response keys from Play Console (classic requests), or
// through Google's decodeIntegrityToken with a service account (any request).
let playIntegrity: PlayIntegrityConfig | undefined;
if (env.PLAY_INTEGRITY_DECRYPTION_KEY && env.PLAY_INTEGRITY_VERIFICATION_KEY) {
  playIntegrity = {
    responseKeys: { decryptionKey: env.PLAY_INTEGRITY_DECRYPTION_KEY, verificationKey: env.PLAY_INTEGRITY_VERIFICATION_KEY },
  };
} else if (env.GOOGLE_SERVICE_ACCOUNT_FILE) {
  playIntegrity = { googleApi: { serviceAccount: readFileSync(env.GOOGLE_SERVICE_ACCOUNT_FILE, 'utf8') } };
}
if (playIntegrity && !production) {
  // Builds Play has not distributed (sideloaded debug builds) and Play Console test responses.
  playIntegrity.appRecognition = ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'];
  playIntegrity.allowTestResponses = true;
}

const android: AndroidConfig | undefined = env.ANDROID_PACKAGE_NAME
  ? {
      packageName: list(env.ANDROID_PACKAGE_NAME),
      // Play Console → App integrity → App signing key certificate, SHA-256.
      certificateSha256Digests: list(env.ANDROID_CERT_SHA256),
      // Hardware key attestation instead, for apps that also run without Google Play.
      ...(env.ANDROID_ATTESTATION === 'key-attestation' ? { keyAttestation: {} } : { playIntegrity }),
    }
  : undefined;

const appCheck = createAppCheck({
  secret: list(env.APP_CHECK_SECRET), // comma-separated to rotate: new secret first
  // Fine for one process. With several instances, implement AppCheckStore (src/store.ts) over Redis or SQL.
  store: new MemoryStore(),
  ios,
  android,
  // Public host names of the API, which request proofs are signed for. Needed behind a
  // proxy that rewrites Host; without it, the Host header must reach this process unchanged.
  proofHosts: env.APP_CHECK_PROOF_HOSTS ? list(env.APP_CHECK_PROOF_HOSTS) : undefined,
  // Simulators, emulators and CI. Development servers only.
  debugTokens: production ? undefined : list(env.APP_CHECK_DEBUG_TOKENS),
  // Log-only while rolling out: failed API checks are reported below and let through, unverified.
  enforce: env.APP_CHECK_ENFORCE !== 'false',
  onEvent: (event) => {
    const where = event.route === 'request' ? `${event.method} ${event.path}` : event.route;
    const letThrough = event.enforced === false ? '(let through: log-only)' : '';
    if (!event.ok) console.warn('[app-check]', where, event.code, event.reason, letThrough);
    if (event.warning) console.warn('[app-check]', where, event.warning);
  },
});

const port = Number(env.PORT ?? 3000);
createAppServer(appCheck).listen(port, () => {
  console.log(`listening on http://localhost:${port} (exchanges under /app-check, protected API under /api)`);
});
