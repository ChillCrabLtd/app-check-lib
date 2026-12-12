---
title: Development and testing
description: Configure a separate development server, use debug tokens for simulators, emulators, and CI, and troubleshoot common failures.
---

Production checks are strict on purpose: builds run from Xcode, sideloaded APKs, simulators and emulators all fail them. Run a **separate development server** with relaxed settings, never relax production.

## Which build needs what

| Build | iOS | Android |
| --- | --- | --- |
| Simulator, emulator, CI | debug token | debug token |
| Run from Xcode on a device | `ios.allowDevelopment: true` | n/a |
| Debug build on a device (Android Studio) | n/a | debug keystore SHA-256 in `certificateSha256Digests`; with Play Integrity also `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Play Console test responses | n/a | `playIntegrity.allowTestResponses: true` |
| TestFlight, Play internal testing | production configuration | production configuration (app signing key from Play Console) |

A development server configuration, as the examples build it:

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // a different secret from production
  store,
  ios: { teamId, bundleId, allowDevelopment: development },
  android: {
    packageName,
    certificateSha256Digests: development ? [releaseDigest, debugKeystoreDigest] : [releaseDigest],
    playIntegrity: {
      responseKeys,
      hardwareKey: {},
      ...(development && { appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'], allowTestResponses: true }),
    },
  },
  debugTokens: development ? process.env.APP_CHECK_DEBUG_TOKENS?.split(',') : undefined,
  exposeErrorDetails: development, // the specific reason in error responses
});
```

## Debug tokens

A debug token is a secret (at least 32 characters, a UUID will do) that a build exchanges for a token without attesting. Whoever has it gets in, so:

- set `debugTokens` **only on development servers**,
- give each developer or CI job their own, so you can revoke one,
- keep them out of release builds (`#if DEBUG` on iOS, `BuildConfig.DEBUG` on Android).

```bash
uuidgen   # one per developer or CI job
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

Debug tokens carry `debug: true` and need no request proof. A server **without** `debugTokens` refuses them, even if it shares the secret, and answers `404` on the `debug` route.

## Try the protocol by hand

With a debug token you can call the backend with `curl`:

```bash
# 1. Exchange the debug token for an app check token
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<one of debugTokens>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. Call the API with it (debug tokens need no proof)
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## Testing your backend

In automated tests, a debug token is the simplest way to get a valid caller. `MemoryStore` takes a clock, and so does the service (`now`), so you can test expiry without waiting:

```ts
let clock = Date.now();
const appCheck = createAppCheck({
  secret: 'test-secret-test-secret-test-secret-0123',
  store: new MemoryStore(() => clock),
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  debugTokens: ['debug-token-debug-token-debug-token-0001'],
  now: () => clock,
});

const { token } = await appCheck.exchangeDebugToken({ debugToken: 'debug-token-debug-token-debug-token-0001', platform: 'ios' });
clock += 3601 * 1000; // the token has expired now
```

## Troubleshooting

Turn on `exposeErrorDetails` on the development server, or log `event.reason` in `onEvent`: the reason names exactly which check failed. The [error codes](/app-check-lib/reference/errors/) page lists what each code means and what the client should do.

| Symptom | Likely cause |
| --- | --- |
| iOS `attestation_rejected`, "development-environment keys are not accepted" | A build from Xcode against a server without `allowDevelopment` |
| iOS `attestation_rejected`, "attestation is for a different app" | Wrong `teamId` or `bundleId` |
| Android "app signing certificate is not accepted" | The upload key's or debug key's SHA-256 instead of the app signing key's |
| Android "app recognition verdict UNRECOGNIZED_VERSION is not accepted" | A sideloaded build: add `'UNRECOGNIZED_VERSION'` on the development server |
| Android "verdict is a Play Console test response" | `allowTestResponses` on the development server only |
| Android "verified boot state is unverified" / "bootloader is unlocked" | An unlocked test device: use a locked one, or a debug token |
| `proof_invalid`, "proof signature is invalid" | Host differs (set `proofHosts`), the path or query was rewritten, or `Authorization` changed after signing |
| `proof_invalid`, "request body does not match the signed digest" | Something parsed and re-serialized the body before the check |
| `proof_invalid`, "proof timestamp is outside the accepted window" | Device clock far off and no token refresh since; the clients resynchronize on refresh |
| `misconfigured` at startup | Read the error message: it names the option |
