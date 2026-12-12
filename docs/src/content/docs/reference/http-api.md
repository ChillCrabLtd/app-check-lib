---
title: HTTP protocol
description: Wire format for exchange routes, token responses, and request proof signatures when implementing a client in another language or framework.
---

What the reference clients send, for writing a client in another language or framework (Flutter, React Native, Kotlin Multiplatform…). The device-side work, generating keys and talking to App Attest or Play Integrity, has to be done natively. Everything else is plain HTTPS and JSON.

The reference clients are the executable version of this page: [Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift), [Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt).

## Conventions

- Every exchange route is `POST <base>/<route>` with a JSON object body, where `<base>` is where your backend mounts them (e.g. `https://api.example.com/app-check`).
- Binary values are **base64** (standard or URL-safe, padding optional).
- Success is `200` with a JSON body. Failure is a 4xx or 5xx with `{ "error": { "code": "…", "message": "…" } }`: see [error codes](/app-check-lib/reference/errors/).
- A challenge is **opaque**: use the string exactly as received. Where something is "signed over the challenge", that means its UTF-8 bytes.

## Token responses

Every route that issues a token answers:

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| Field | Meaning |
| --- | --- |
| `token` | Send it as `X-App-Check` on API requests |
| `expiresIn` | Seconds until it expires. Refresh a few minutes before |
| `expiresAt` | Unix seconds. **Server clock = `expiresAt - expiresIn`**: use it for proof timestamps |
| `keyId` | Android attestations only: the device key's identifier for later `android/assert` calls |

## `challenge`

Request: `{}`. Response: `{ "challenge": "…", "expiresIn": 300 }`. Get a new one before every attestation or refresh; each is accepted once.

## iOS

### `ios/attest`

```json
{ "keyId": "<from generateKey>", "challenge": "<challenge>", "attestation": "<base64>" }
```

`attestation` is the result of `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))`.

### `ios/assert`

```json
{ "keyId": "<attested keyId>", "challenge": "<new challenge>", "assertion": "<base64>" }
```

`assertion` is `generateAssertion(keyId, clientDataHash: SHA256(challenge))`. On `unknown_key` or `reattestation_required`, generate and attest a new key.

## Android

### `android/play-integrity`

```json
{
  "challenge": "<challenge>",
  "integrityToken": "<Play Integrity token>",
  "publicKey": "<base64 SubjectPublicKeyInfo of the P-256 device key>",
  "signature": "<base64 ECDSA-SHA256 signature of the challenge by the device key>",
  "certificateChain": ["<base64 DER, leaf first>", "…"],
  "packageName": "com.example.app"
}
```

- Request the integrity token with nonce (classic) or request hash (standard) set to
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))`, unpadded, where `publicKey` is the SubjectPublicKeyInfo bytes. The library exports it as `playIntegrityRequestHash(challenge, publicKey)`.
- `certificateChain` is required with `hardwareKey`: create the key with `setAttestationChallenge(challenge as UTF-8)` and send `KeyStore.getCertificateChain(alias)`.
- `packageName` is optional; needed with `googleApi` when the server serves several packages.
- Signatures may be DER (as `java.security.Signature` produces) or raw `r ‖ s` (64 bytes).

### `android/key-attestation`

```json
{
  "challenge": "<challenge>",
  "certificateChain": ["<base64 DER, leaf first>", "…"],
  "signature": "<base64 ECDSA-SHA256 signature of the challenge by the device key>",
  "packageName": "com.example.app"
}
```

The key must be an EC P-256 key generated in the Keystore with `setAttestationChallenge(challenge as UTF-8)`.

### `android/assert`

```json
{ "keyId": "<keyId from the attestation response>", "challenge": "<new challenge>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<one of the server's debugTokens>", "platform": "ios" }
```

Answers `404` when the server has no debug tokens.

## API requests

Each protected request carries two headers:

| Header | Value |
| --- | --- |
| `X-App-Check` | The token |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>` (not needed with a debug token) |

| Part | Value |
| --- | --- |
| `timestamp` | Unix seconds **on the server's clock** (within 60 s of it) |
| `nonce` | 16 random bytes, base64url without padding (16 to 64 characters accepted) |
| `bodyDigest` | base64 or base64url SHA-256 of the exact body bytes (of zero bytes when there is no body), as signed |
| `signature` | See below |

The signed message is these lines joined with `\n`, without a trailing newline:

```text
app-check-proof:v1
<host>
<METHOD>
<path and query>
<timestamp>
<nonce>
<bodyDigest>
<authorizationDigest>
```

| Line | Rule |
| --- | --- |
| `host` | Lower case, no trailing dot, port omitted when it is 80 or 443; IPv6 in brackets |
| `METHOD` | Upper case |
| `path and query` | Exactly as sent, e.g. `/api/orders?page=2`; no `?` when the query is empty |
| `authorizationDigest` | base64url (unpadded) SHA-256 of the `Authorization` header without surrounding spaces and tabs; of the empty string when there is none |

**Signature:**

- **iOS:** `base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`.
- **Android:** `base64(ECDSA-SHA256(message as UTF-8))` with the device key (DER or raw `r ‖ s`).

The library exports `createProofMessage` and `proofAuthorizationDigest`, and the test vector in [`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) (repeated in the clients' comments) lets you check your implementation byte for byte.

## Client behaviour checklist

- Keep one token and the key it is bound to together; never sign with a key the token is not bound to.
- Refresh a few minutes before `expiresAt`; share one refresh between concurrent requests.
- On `401` with `token_*` or `proof_invalid`: drop the token, get a new one, sign the request again, retry **once**.
- On `unknown_key` or `reattestation_required`: drop the key, generate and attest a new one.
- On `invalid_challenge`: get a new challenge.
- On `429`, `503` (`provider_unavailable`) or network errors: back off, honouring `Retry-After`.
- Sign each attempt anew (retries and redirects included): with `oneTimeProofs`, a resent proof is refused.
