---
title: Going to production
description: Roll out app attestation safely in log-only mode, verify the production checklist, and monitor key signals.
---

Turning on app attestation in front of an existing API is a rollout, not a switch: old app versions without the client, devices that cannot attest and configuration mistakes all show up only with real traffic. The library has a **log-only mode** for exactly this.

## Roll out in log-only mode

```mermaid
flowchart LR
    A["1. Ship the client<br/>in a new app version"] --> B["2. Server: enforce: false<br/>(log-only)"]
    B --> C["3. Watch onEvent<br/>which versions and devices fail"]
    C --> D["4. Enforce on sensitive<br/>routes first"]
    D --> E["5. enforce: true<br/>everywhere"]
```

With `enforce: false`, a request that fails `check` or `checkRequest` is **not** rejected: it is reported through `onEvent` (with `enforced: false`) and goes on as `{ verified: false }`, without a caller. Exchanges are never relaxed: a device that fails attestation gets no token either way.

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller is trustworthy
} else {
  // let it through as before app check, but give nothing away:
  // no rewards, no rate-limit identity from the token
}
```

Routes that grant something can enforce even while the rest is log-only:

```ts
await appCheck.check(input, { enforce: true }); // throws on failure, whatever the configuration says
```

When the logs show that current app versions pass, set `enforce: true` (the default) and force an update for versions without the client.

## Production checklist

- [ ] `APP_CHECK_SECRET` is random and differs between development and production.
- [ ] No `allowDevelopment`, `debugTokens`, debug keystore digests, `UNRECOGNIZED_VERSION` or `allowTestResponses` in production.
- [ ] `certificateSha256Digests` holds the **app signing key** from Play Console.
- [ ] Several instances share one store, and its `add` is atomic.
- [ ] Rate limits: per IP on `/app-check/*`, per `caller.deviceId` on the API.
- [ ] `oneTimeProofs` (needs a shared store), or idempotency keys on non-idempotent operations: otherwise a captured request can be resent within `proofMaxAgeSeconds` (60 s).
- [ ] `proofHosts` lists your public API host names, on every service that verifies tokens.
- [ ] `onEvent` logs rejections and alerts on `warning`s; `exposeErrorDetails` is off.
- [ ] `enforce` is on (the default) once log-only shows current app versions passing.
- [ ] Android with Play Integrity: `hardwareKey` is on (client: `attestKey = true`).
- [ ] Android: daily Play Integrity attestations fit the app's quota. With `googleApi`, `maxDecodesPerMinute` caps decodes.
- [ ] Android key attestation: the revocation list stays fresh; alert on its staleness warning.

## Monitoring

Watch these in your logs or metrics (all from `onEvent`):

| Signal | What it can mean |
| --- | --- |
| Rising `attestation_rejected` on one platform | A configuration change, a new OS release, or an attack: read `reason` |
| Many `unknown_key` / `reattestation_required` | Keys expiring (`keyTtlSeconds`, `reattestAfterSeconds`) or a store that lost data |
| `provider_unavailable` | Apple, Google or the revocation list unreachable; clients back off |
| `internal_error`, `misconfigured` | A bug or a configuration problem on your side |
| `warning` on an exchange | E.g. the Android revocation list could not be refreshed for days |
| Many requests per `caller.deviceId` | One device driving abuse: a per-device rate limit catches it |

## Revoking a device

A device key record is stored under its `deviceId`. Deleting it stops that key from refreshing tokens:

```ts
await store.delete(caller.deviceId); // e.g. "ios:…" or "android:…"
```

Tokens already issued stay valid until they expire (one hour by default), and the app can attest a new key, which gets a new `deviceId`. To shut someone out for good, block their **account**, not a device ID.

## Defaults worth knowing

| Option | Default | Meaning |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | Token lifetime |
| `challengeTtlSeconds` | 300 | Challenge lifetime |
| `proofMaxAgeSeconds` | 60 | How far a proof's timestamp may be from the server clock |
| `clockSkewSeconds` | 60 | Tolerance on certificate and token timestamps |
| `oneTimeChallenges` | `true` with a store | A challenge is accepted once |
| `oneTimeProofs` | `false` | Refuse an exact resend of a request within the proof window |
| `ios.keyTtlSeconds` | 90 days | Unused iOS keys are forgotten |
| `android.*.reattestAfterSeconds` | 30 days | Android keys attest again |
