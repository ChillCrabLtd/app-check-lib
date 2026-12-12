---
name: chillcrab-app-check
description: Integrate the @chillcrab/app-check library, which verifies that API requests come from a genuine iOS or Android app on a real device (Apple App Attest, Google Play Integrity, Android hardware key attestation). Use this skill whenever a project depends on or wants to add @chillcrab/app-check, or the user asks to protect a backend or API from bots, scripts, emulators, modified or repackaged apps, to add App Attest, DeviceCheck, Play Integrity or key attestation, to verify X-App-Check tokens or X-App-Check-Proof request signatures, to wire the AppCheckClient Swift or Kotlin reference clients into a mobile app, or to debug app check errors such as attestation_rejected, proof_invalid, token_expired or misconfigured — even when the library is not named.
---

# Integrating @chillcrab/app-check

`@chillcrab/app-check` lets a backend accept API requests only from the genuine app on a real device. It runs on Node.js ≥ 26.14.0 and Cloudflare Workers, with no runtime dependencies.

## The model, in one paragraph

The app gets a **challenge** from the backend and **attests** a new device key once: App Attest on iOS, Play Integrity or hardware key attestation on Android. The backend stores the key and issues a short-lived **token** (JWT, 1 h). The app then sends every API request with `X-App-Check: <token>` and `X-App-Check-Proof: <signature by the device key over host, method, path, time, nonce, body hash and Authorization>`. When the token expires, the app refreshes it by signing a new challenge (`ios/assert`, `android/assert`), with no call to Apple or Google. Checking a request costs one token check and one signature check, with no storage.

## Sources of truth

Read these from the installed package rather than guessing an API. They are kept in sync with the code:

| What | Where (`node_modules/@chillcrab/app-check/…`) |
| --- | --- |
| Every option, default and type, with docs | `dist/index.d.mts` (search `interface AppCheckConfig`, `IosConfig`, `AndroidConfig`, `PlayIntegrityConfig`, `KeyAttestationConfig`) |
| Node backend, no framework | `examples/backend/server.ts` (configuration), `examples/backend/app.ts` (HTTP layer) |
| Cloudflare Workers backend (Hono, D1 store, rate limits) | `examples/cloudflare/src/index.ts`, `src/app.ts`, `src/store.ts`, `wrangler.jsonc` |
| iOS client (Swift, iOS 15+) | `examples/ios/AppCheckClient.swift` |
| Android client (Kotlin, minSdk 24) | `examples/android/AppCheckClient.kt`, `examples/android/PlayIntegrity.kt` |

Human-readable docs: https://chillcrabltd.github.io/app-check-lib/

## Workflow

### 1. Find out before writing code

Answer these from the codebase, and ask the user only what the code cannot tell you:

- **Backend runtime and framework**: Node (`node:http`, Express, Fastify, Hono…) or Workers. This decides between `check` (you pass headers and body) and `checkRequest`/`fetch` (standard `Request`).
- **How many instances**: one process can use `MemoryStore`; anything with several instances or serverless needs a shared store (Redis, SQL, D1) with an **atomic** `add`.
- **Platforms shipped**: iOS, Android, or both.
- **Android distribution**: only Google Play → Play Integrity (`android.playIntegrity` with `hardwareKey: {}`); other stores, sideloading or devices without Play → key attestation (`android.keyAttestation: {}`). The server accepts exactly one Android flow.
- **Where user credentials travel**: the proof signs `Authorization`. Credentials in cookies or custom headers are not bound to it.
- **Proxy or CDN in front**: if `Host` may be rewritten, set `proofHosts` to the public API host names.

### 2. Configure the service once

Create one instance per process and reuse it (it caches keys and the Android revocation list). Read `references/backend.md` for the configuration template, the store implementations and the framework recipes.

Values the user must supply, and where they come from:

- `secret`: random, ≥ 32 characters, different per environment (`openssl rand -base64 48`). Never hard-code it.
- `ios.teamId` (10-character App ID prefix) and `ios.bundleId`.
- `android.packageName` and `android.certificateSha256Digests`: the SHA-256 of the **app signing key** from Play Console → App integrity → App signing (not the upload key).
- Play Integrity: `responseKeys` (decryption and verification keys from Play Console → App integrity → Response encryption) or `googleApi` (service account of the linked Cloud project).

Put secrets in environment variables or the platform's secret store, and name them in the project's `.env.example` or equivalent.

### 3. Serve the exchange routes

Mount all of them under one prefix, usually `/app-check/`, with one call: `appCheck.fetch(request, { basePath: '/app-check' })` or `appCheck.handle(route, parsedJsonBody)`. Do not list routes yourself. Add a per-IP rate limit in front.

### 4. Check every protected API request

In a middleware that runs **before anything reads or parses the body**, call `appCheck.check({ token, proof, host, method, path, authorization, body })` or `appCheck.checkRequest(request)`. On failure it throws an `AppCheckError`: answer with `appCheck.errorResult(error)`. On success use `result.caller` (`platform`, `appId`, `deviceId`, `debug`, `development`).

### 5. Add the client to the apps

Copy the reference client files into the app and use them; do not rewrite the protocol. Read `references/clients.md` for setup, usage and the 401 retry rule. For other client stacks (Flutter, React Native), the clients' source is the protocol specification.

### 6. Development and test configuration

A separate development configuration, never in production: `ios.allowDevelopment: true` (builds from Xcode), the debug keystore digest and `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` and `allowTestResponses: true` (Android debug builds), and `debugTokens` for simulators, emulators and CI. Gate each on an explicit environment check.

### 7. Roll out and verify

Start with `enforce: false` (log-only) on an existing API with users, watch `onEvent`, then enforce. Read `references/troubleshooting.md` for error codes and the production checklist. Before finishing, run the project's type checker and tests, and, if there is a running backend, exchange a debug token and call a protected route (see the troubleshooting reference).

## Rules that are easy to get wrong

- **Body integrity.** The proof signs the SHA-256 of the exact body bytes. Pass the raw bytes, `null` for no body, or a function that reads them, never a re-serialized parsed object. In Express, use `express.raw()` on API routes, not `express.json()`, and let handlers parse the buffer. `'unchecked'` is only for streamed uploads that the handler hashes itself.
- **Exact path.** `path` is the path and query exactly as requested (`req.originalUrl`, `url.pathname + url.search`), before any rewriting.
- **Booleans are booleans.** Every boolean option rejects strings: convert env vars explicitly (`env.X === 'true'`). `createAppCheck` throws `misconfigured` otherwise, at startup.
- **Atomic `add`.** With `ios` or `android` configured the store must implement `add` as one atomic operation (`SET NX EX`, `INSERT … ON CONFLICT … WHERE expired`), never `get` then `put`.
- **One Android flow.** Configure `playIntegrity` or `keyAttestation`, not both; the Android client must use the matching `Attestation`.
- **`hardwareKey` needs `attestKey = true`.** With `playIntegrity.hardwareKey`, the Kotlin client must be built with `Attestation.PlayIntegrity(provider, attestKey = true)`.
- **Debug tokens are development-only.** Never configure `debugTokens` in production or compile a debug token into a release build.
- **`deviceId` is not a user.** Use it for rate limits and abuse signals; keep the app's own authentication. A reinstall gets a new `deviceId`.
- **Log-only means unverified.** With `enforce: false`, `result.verified` may be false: grant nothing (rewards, quotas) to such requests, or pass `{ enforce: true }` on those routes.
- **Do not weaken checks to make a test pass.** If an attestation is rejected, read the reason (`onEvent`'s `reason`, or `exposeErrorDetails` on a development server) and fix the cause.

## References

- `references/backend.md`: configuration template, `AppCheckStore` for Redis and SQL, Express, Hono, `node:http` and Workers recipes, ES256 tokens for several services, logging.
- `references/clients.md`: iOS and Android client setup and usage, Play Console steps, debug tokens on devices.
- `references/troubleshooting.md`: error codes and what to do, common rejection reasons, smoke test with `curl`, production checklist.
