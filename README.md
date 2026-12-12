# @chillcrab/app-check

A Node.js (TypeScript) library that verifies requests come from your genuine app on a real device:

- **iOS:** App Attest.
- **Android:** Play Integrity, or hardware key attestation instead for apps that also run without Google Play.

The device attests once, the server issues a short-lived token, and every API request carries that token plus a signature from the device key. Verifying a token needs no storage and no network calls. No runtime dependencies; runs on Node.js ≥ 26.14.0 or Cloudflare Workers.

## Documentation

**https://chillcrabltd.github.io/app-check-lib/**: how App Attest, Play Integrity and key attestation work, a step-by-step integration guide, the HTTP protocol, error codes, and a [skill for AI coding agents](skills/chillcrab-app-check/SKILL.md).

## Install

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // or require(...)
```

## Usage

| | Example code |
| --- | --- |
| Backend (`node:http`) | [examples/backend](examples/backend): `app.ts` (HTTP layer), `server.ts` (configuration), [.env.example](examples/backend/.env.example) |
| Backend on Cloudflare (Hono, D1) | [examples/cloudflare](examples/cloudflare): [wrangler.jsonc](examples/cloudflare/wrangler.jsonc) (setup and deploy), `src/app.ts` (HTTP layer), `src/index.ts` (configuration), `src/store.ts` (D1 store) |
| iOS (15+) | [examples/ios/AppCheckClient.swift](examples/ios/AppCheckClient.swift); enable the **App Attest** capability |
| Android (minSdk 24) | [examples/android/AppCheckClient.kt](examples/android/AppCheckClient.kt) and [PlayIntegrity.kt](examples/android/PlayIntegrity.kt); add `com.google.android.play:integrity` |

```bash
cp examples/backend/.env.example examples/backend/.env
npm run example:backend
```

The backend has two parts and works with any framework:

- `POST /app-check/<route>` → `appCheck.handle(route, body)`
- API routes → `appCheck.check({ token, proof, host, method, path, body, authorization })` → `{ verified: true, caller }` (`body` is required: `'unchecked'` skips comparing it; `authorization` is the request's `Authorization` header, which the proof signs); on failure → `appCheck.errorResult(error)`

With standard `Request`/`Response`: `appCheck.fetch(request, { basePath })` and `appCheck.checkRequest(request)`. `verifyToken`, `verifyProof` and `verifyRequest` are the same checks as building blocks, always enforced.

## Configuration

Every option and its default is documented in [src/config.ts](src/config.ts). An invalid configuration throws a `misconfigured` error from `createAppCheck`.

```ts
const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!,
  store: new MemoryStore(),
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // app signing key, from Play Console
    playIntegrity: { responseKeys: { decryptionKey: '…', verificationKey: '…' } },
    // For hardware key attestation, replace the line above with: keyAttestation: {}
  },
});
```

- `store`: `MemoryStore` for a single process; with several instances, implement `AppCheckStore` (`get`/`put`/`delete`, and an atomic `add` so a challenge or proof is used once even by concurrent requests) on Redis, SQL, etc.
- `android.playIntegrity` needs exactly one way to decode tokens:
  - `responseKeys`: decoded locally, classic requests (the Android client's default). Get the keys from Play Console → App integrity → Response encryption.
  - `googleApi`: decoded by Google, classic and standard requests. Needs a service account in the linked Cloud project.
- `android.playIntegrity.hardwareKey: {}`: also require the device key's certificate chain, proving the key is held by the secure hardware. The client uses `attestKey = true`.
- `android.keyAttestation`: hardware key attestation, verified offline against Google's attestation roots, without quota or Google Play. The client uses `Attestation.KeyAttestation`.
- Android takes exactly one of the two, so a device cannot pick the easier one. Switching sends registered devices back to attest through the new flow.
- `tokenKeys`: sign tokens with ES256 instead of HS256, so services that only verify tokens hold a public key and cannot issue them.
- `enforce: false`: log-only while rolling out: a request that fails `check` is reported through `onEvent` and goes on as `{ verified: false }`, with no caller; exchanges stay strict.

## Testing before release

| Scenario | Dev server configuration |
| --- | --- |
| iOS build from Xcode | `ios.allowDevelopment: true` |
| Android debug build | add the debug keystore SHA-256 to `certificateSha256Digests` and `playIntegrity.appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Simulator, emulator, CI | `debugTokens` |

TestFlight and Play internal testing work with the production configuration; on Android, use the SHA-256 of the **app signing key** from Play Console.

## Production checklist

- [ ] `APP_CHECK_SECRET` is random and differs between dev and production.
- [ ] No `allowDevelopment`, `debugTokens`, debug digests, `UNRECOGNIZED_VERSION` or `allowTestResponses`.
- [ ] With several instances, a shared store instead of `MemoryStore`.
- [ ] Rate limits per IP on `/app-check/*` and per `caller.deviceId` on the API.
- [ ] `oneTimeProofs` (with a shared store), or idempotency keys on non-idempotent operations: otherwise a captured request can be replayed within `proofMaxAgeSeconds`.
- [ ] `proofHosts` behind a proxy that rewrites `Host`, and on every service when several verify tokens (with `tokenKeys`).
- [ ] `onEvent` logs rejections and alerts on `warning`s; `exposeErrorDetails` is off.
- [ ] `enforce` back on (the default) once log-only shows the current app versions passing. Until then, routes that grant something pass `{ enforce: true }` or refuse `verified: false`.
- [ ] Android with Play Integrity: `hardwareKey` (client: `attestKey = true`), so a device key cannot be copied off the device.
- [ ] Daily Play Integrity attestations stay within the app's quota. With `googleApi`, decodes have a quota too: protect it with `hardwareKey` or the per-IP limit above, and cap it with `maxDecodesPerMinute`.

## License

[MIT](LICENSE)
