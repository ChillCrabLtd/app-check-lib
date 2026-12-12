# Troubleshooting and production reference

## Contents

- Seeing why something failed
- Error codes
- Common rejection reasons
- Smoke test with curl
- Production checklist

## Seeing why something failed

Error responses carry a generic message on purpose. The specific reason is in `onEvent`'s `event.reason`, or in the response when `exposeErrorDetails: true` is set (development servers only). Always read it before changing configuration.

## Error codes

| Code | Status | Meaning | Client action |
| --- | --- | --- | --- |
| `invalid_request` | 400 | Missing or malformed field | Fix the client |
| `invalid_challenge` | 400 | Challenge expired, used, or foreign | New challenge |
| `attestation_rejected` | 403 | Attestation failed a check | Do not loop; read the reason |
| `assertion_rejected` | 403 | Refresh signature invalid | Client bug; attest a new key if it persists |
| `unknown_key`, `reattestation_required` | 401 | Key unknown, expired, or due for attestation | Drop the key, attest a new one |
| `provider_unavailable` | 503 | Google or the revocation list unreachable | Back off, honour `Retry-After` |
| `platform_not_configured` | 404 | Platform or Android flow not configured | Fix configuration |
| `token_missing`, `token_invalid`, `token_expired` | 401 | Token absent, bad or expired | Refresh, retry once |
| `proof_missing`, `proof_invalid` | 401 | Proof absent or not matching the request | Refresh, sign again, retry once |
| `payload_too_large` | 413 | Body over the limit | Raise `maxBodyBytes` or use `verifyBody: false` for uploads |
| `misconfigured` | 500 | Invalid configuration (at startup) or wrong API use | Read the message: it names the option |
| `internal_error` | 500 | Unexpected error, such as the store being down | See `event.error` |

## Common rejection reasons

| Reason (in `event.reason`) | Cause | Fix |
| --- | --- | --- |
| development-environment keys are not accepted | Xcode build against a server without `allowDevelopment` | Development server: `ios.allowDevelopment: true` |
| attestation is for a different app | Wrong `teamId` / `bundleId` | Correct the configuration |
| app signing certificate is not accepted / app is not signed with an accepted certificate | Upload key or wrong digest | Use the app signing key's SHA-256 from Play Console (debug keystore on development only) |
| app recognition verdict UNRECOGNIZED_VERSION is not accepted | Sideloaded build | Development server: add `'UNRECOGNIZED_VERSION'` |
| verdict is a Play Console test response | Tester account | Development server: `allowTestResponses: true` |
| verified boot state … / bootloader is unlocked | Unlocked test device | Locked device, or a debug token |
| certificateChain is required | Server has `hardwareKey`, client lacks `attestKey = true` | Fix the client |
| proof signature is invalid | Host rewritten, path rewritten, `Authorization` changed after signing, or body bytes changed | `proofHosts`; sign after setting headers; pass raw body |
| request body does not match the signed digest | Body parsed and re-serialized before the check | Pass the raw bytes |
| proof timestamp is outside the accepted window | Device clock off without refresh | Client invalidates the token and retries |
| proof was already used | Same request resent with `oneTimeProofs` | Sign each attempt anew |
| ios and android require a store that implements add | Custom store without atomic `add` | Implement `add` atomically |
| … must be true or false | Boolean option given a string | Convert env vars: `env.X === 'true'` |

## Smoke test with curl

With a development server that has a debug token:

```bash
curl -s -X POST "$BASE/app-check/challenge"
curl -s -X POST "$BASE/app-check/debug" -H 'content-type: application/json' \
  -d '{"debugToken":"'"$DEBUG_TOKEN"'","platform":"ios"}'
# → {"token":"…","expiresIn":3600,"expiresAt":…}
curl -s "$BASE/api/<protected route>" -H "x-app-check: $TOKEN"   # debug tokens need no proof
curl -s "$BASE/api/<protected route>"                            # → 401 token_missing
```

## Production checklist

- `APP_CHECK_SECRET` random, ≥ 32 characters, different from development.
- No `allowDevelopment`, `debugTokens`, debug keystore digests, `UNRECOGNIZED_VERSION` or `allowTestResponses`.
- Shared store with atomic `add` when there are several instances.
- Rate limits: per IP on `/app-check/*`, per `caller.deviceId` on the API.
- `oneTimeProofs` (shared store) or idempotency keys on non-idempotent operations.
- `proofHosts` set to the public API host names on every verifying service.
- `onEvent` logs failures and alerts on warnings; `exposeErrorDetails` off.
- Existing API with users: `enforce: false` first, then `enforce: true` once current app versions pass. Routes that grant something use `{ enforce: true }` or refuse unverified callers meanwhile.
- Android Play Integrity: `hardwareKey: {}` with `attestKey = true` on the client; daily attestations within quota.
