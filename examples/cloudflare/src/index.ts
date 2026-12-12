// Worker entry of the Cloudflare example: builds the app check service from the Worker's
// vars and secrets (see wrangler.jsonc), serves the Hono app (app.ts), and purges expired
// rows from the D1 store on the cron trigger.

import {
  AppCheckError,
  createAppCheck,
  type AndroidConfig,
  type AppCheck,
  type AppCheckConfig,
  type AppCheckEvent,
  type IosConfig,
  type PlayIntegrityConfig,
} from '@chillcrab/app-check';
import { createApp } from './app';
import { D1Store } from './store';

/** Secrets this example reads. Which of them a deployment must set: `secrets.required` in wrangler.jsonc. */
type SecretName =
  | 'APP_CHECK_SECRET'
  | 'APP_CHECK_DEBUG_TOKENS'
  | 'PLAY_INTEGRITY_DECRYPTION_KEY'
  | 'PLAY_INTEGRITY_VERIFICATION_KEY'
  | 'GOOGLE_SERVICE_ACCOUNT';

function secret(env: Env, name: SecretName): string | undefined {
  return (env as unknown as Partial<Record<SecretName, string>>)[name] || undefined;
}

const list = (value: string | undefined): string[] => (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);

/** The app check configuration for this Worker's environment. Exported for tests. */
export function configFrom(env: Env): AppCheckConfig {
  // Options for builds that cannot pass production checks (run from Xcode or Android Studio,
  // simulators, emulators) exist only where ENVIRONMENT says so: `wrangler dev` and the `dev`
  // environment. Production, TestFlight and Play testing tracks use the production Worker.
  const development = env.ENVIRONMENT === 'development';

  const ios: IosConfig | undefined = env.IOS_TEAM_ID
    ? { teamId: env.IOS_TEAM_ID, bundleId: list(env.IOS_BUNDLE_ID), allowDevelopment: development }
    : undefined;

  // Play Integrity: response keys from Play Console (decoded here, classic requests), or a
  // service account of the linked Cloud project (decoded by Google, any request).
  let playIntegrity: PlayIntegrityConfig | undefined;
  const decryptionKey = secret(env, 'PLAY_INTEGRITY_DECRYPTION_KEY');
  const verificationKey = secret(env, 'PLAY_INTEGRITY_VERIFICATION_KEY');
  const serviceAccount = secret(env, 'GOOGLE_SERVICE_ACCOUNT');
  if (decryptionKey && verificationKey) {
    playIntegrity = { responseKeys: { decryptionKey, verificationKey } };
  } else if (serviceAccount) {
    playIntegrity = { googleApi: { serviceAccount } };
  }
  if (playIntegrity) {
    // Also require the device key's certificate chain (client: `attestKey = true`).
    playIntegrity.hardwareKey = {};
    if (development) {
      // Builds Play has not distributed (sideloaded debug builds) and Play Console test responses.
      playIntegrity.appRecognition = ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'];
      playIntegrity.allowTestResponses = true;
    }
  }

  const keyAttestation = env.ANDROID_ATTESTATION === 'key-attestation';
  if (env.ANDROID_PACKAGE_NAME && !keyAttestation && !playIntegrity) {
    throw new AppCheckError(
      'misconfigured',
      'Play Integrity needs the secrets PLAY_INTEGRITY_DECRYPTION_KEY and PLAY_INTEGRITY_VERIFICATION_KEY, or GOOGLE_SERVICE_ACCOUNT',
    );
  }
  const android: AndroidConfig | undefined = env.ANDROID_PACKAGE_NAME
    ? {
        packageName: list(env.ANDROID_PACKAGE_NAME),
        // Play Console → App integrity → App signing key certificate, SHA-256. In `dev`, add the debug keystore's.
        certificateSha256Digests: list(env.ANDROID_CERT_SHA256),
        // Exactly one flow: hardware key attestation instead, for apps that also run without Google Play.
        ...(keyAttestation ? { keyAttestation: {} } : { playIntegrity }),
      }
    : undefined;

  const proofHosts = list(env.APP_CHECK_PROOF_HOSTS);
  return {
    // Comma-separated to rotate: the new secret first.
    secret: list(secret(env, 'APP_CHECK_SECRET')),
    store: new D1Store(env.DB),
    ios,
    android,
    // The host names the app sends API requests to; proofs are signed for them.
    proofHosts: proofHosts.length > 0 ? proofHosts : undefined,
    debugTokens: development ? list(secret(env, 'APP_CHECK_DEBUG_TOKENS')) : undefined,
    enforce: flag(env.APP_CHECK_ENFORCE, 'APP_CHECK_ENFORCE'),
    onEvent: log,
  };
}

/** "true" or "false"; unset means true. Anything else is refused rather than guessed. */
function flag(value: string | undefined, name: string): boolean {
  if (value === undefined || value === '' || value === 'true') return true;
  if (value === 'false') return false;
  throw new AppCheckError('misconfigured', `${name} must be "true" or "false"`);
}

/**
 * Failures and warnings, as structured Workers Logs: query them by `code`, `route`, `path`
 * or `letThrough`. Successes are left to the request logs, which count every request.
 */
function log(event: AppCheckEvent): void {
  if (event.ok && !event.warning) return;
  const { error, extensions: _, ...fields } = event;
  const entry = { message: 'app-check', ...fields, letThrough: !event.ok && event.enforced === false };
  if (event.code === 'internal_error' || event.code === 'misconfigured') console.error({ ...entry, error: String(error) });
  else console.warn(entry);
}

// One service per isolate: it caches imported keys and the Android revocation list.
const services = new WeakMap<Env, AppCheck>();

function appCheckFor(env: Env): AppCheck {
  let service = services.get(env);
  if (!service) {
    service = createAppCheck(configFrom(env));
    services.set(env, service);
  }
  return service;
}

const app = createApp(appCheckFor);

/** Rows deleted per statement, and statements per run: up to 100,000 expired rows an hour. */
const PURGE_BATCH = 5000;
const PURGE_BATCHES = 20;

export default {
  fetch: app.fetch,
  // Every exchange leaves a used challenge behind, so the hourly purge runs until it is done.
  async scheduled(_controller, env) {
    const store = new D1Store(env.DB);
    let removed = 0;
    for (let batch = 0; batch < PURGE_BATCHES; batch++) {
      const count = await store.purge(PURGE_BATCH);
      removed += count;
      if (count < PURGE_BATCH) {
        console.log({ message: 'app-check store purged', removed });
        return;
      }
    }
    console.warn({ message: 'app-check store purge stopped with expired rows left; it continues next hour', removed });
  },
} satisfies ExportedHandler<Env>;
