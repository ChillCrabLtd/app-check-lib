---
title: Error codes
description: Reference of all AppCheckError codes, HTTP status codes, and expected client actions.
---

Every failure is an `AppCheckError` with a `code`, a fixed HTTP `status`, a generic `publicMessage` that is safe to send, and a specific `message` for your logs. `appCheck.errorResult(error)` turns any error into a response:

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

4xx codes are for the client to act on. 5xx codes point at the server: its configuration, a bug, or an unreachable provider.

## Exchanges (`/app-check/*`)

| Code | Status | Meaning | What the client should do |
| --- | --- | --- | --- |
| `invalid_request` | 400 | Missing, malformed or oversized field | Fix the client; do not retry as is |
| `payload_too_large` | 413 | Body over the limit | Fix the client |
| `invalid_challenge` | 400 | Challenge expired, already used, or not from this server | Get a new challenge and try again |
| `attestation_rejected` | 403 | The attestation failed a check (app, device, environment, policy) | Do not retry in a loop; the reason is in the server logs |
| `assertion_rejected` | 403 | A refresh signature did not verify (wrong key, or an iOS assertion replayed) | Usually a client bug; if it persists, attest a new key |
| `unknown_key` | 401 | The server does not know this key (expired, deleted, never registered) | Drop the key, attest a new one |
| `reattestation_required` | 401 | The key is due for a fresh attestation, or the policy changed | Drop the key, attest a new one |
| `provider_unavailable` | 503 | Google's API or the Android revocation list is unreachable | Back off, honour `Retry-After` |
| `platform_not_configured` | 404 | The server has no `ios`, or no `android`, or not this Android flow | Fix the server or the client configuration |
| `not_found` | 404 | Unknown route, or `debug` on a server without debug tokens | Check the URL |
| `method_not_allowed` | 405 | Not a `POST` | Use `POST` |

## API requests (`check`, `checkRequest`)

| Code | Status | Meaning | What the client should do |
| --- | --- | --- | --- |
| `token_missing` | 401 | No `X-App-Check` header | Get a token |
| `token_invalid` | 401 | Bad signature, wrong issuer, debug or development token not accepted here | Drop the token, refresh, retry once |
| `token_expired` | 401 | The token has expired | Refresh, retry once |
| `proof_missing` | 401 | No `X-App-Check-Proof` header | Sign the request |
| `proof_invalid` | 401 | Bad signature, wrong host, body mismatch, timestamp outside the window, or nonce reused | Refresh the token (resynchronizes the clock), sign again, retry once |
| `payload_too_large` | 413 | Body over `maxBodyBytes` for the proof check | Use `verifyBody: false` on upload routes |

## Server-side codes

| Code | Status | Meaning |
| --- | --- | --- |
| `misconfigured` | 500 | Thrown by `createAppCheck` at startup for an invalid configuration, or at runtime when the API is called wrongly (e.g. `check` without `body`) |
| `internal_error` | 500 | An unexpected error, such as the store being down. The original error is in `onEvent`'s `error` |

## Seeing the reason

The `message` in responses is generic on purpose: a detailed reason helps attackers tune their attempts. To see it:

- log `event.reason` in `onEvent` (always available), or
- set `exposeErrorDetails: true` on a **development** server to put it in responses.
