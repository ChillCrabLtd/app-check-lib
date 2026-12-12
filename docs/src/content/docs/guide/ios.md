---
title: iOS app
description: Enable Apple App Attest and integrate the Swift reference client into your iOS app.
---

On iOS the library uses **App Attest**. The repository ships a reference client, [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift): one file, iOS 15+, nothing outside the SDK. Copy it into your app.

## 1. Turn on App Attest

1. In the Apple Developer portal, open your App ID and enable the **App Attest** capability.
2. In Xcode, add the **App Attest** capability to the app target. Xcode adds the `com.apple.developer.devicecheck.appattest-environment` entitlement.
3. Note your **Team ID** (the App ID prefix, 10 characters) and **bundle ID**.

## 2. Configure the server

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // or a list, e.g. the app and its extensions
}
```

| Option | Default | When to change it |
| --- | --- | --- |
| `allowDevelopment` | `false` | `true` on development servers, for builds run from Xcode (App Attest development environment) |
| `keyTtlSeconds` | 90 days | A key unused for this long is forgotten; the app then attests a new one |
| `reattestAfterSeconds` | unset | Force a fresh attestation periodically (e.g. 180 days) |
| `allowedValidationCategories` | unset | Only accept App Store (4), TestFlight (2), development (3) or ad hoc/enterprise (5) builds |
| `checkAttestation` | unset | Extra policy on new keys, such as Apple's fraud metric from the receipt |

## 3. Use the client

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // set before signing
request = try await appCheck.authorized(request) // adds X-App-Check and X-App-Check-Proof
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` gets a token when needed (attesting the first time, refreshing with an assertion later) and signs this exact request. Set the body and the `Authorization` header **before** calling it: both are signed.

### Handle a 401

```swift
// errorCode(from:) is yours: it decodes { "error": { "code": "…" } } from the body.
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // authorize again (a new proof each attempt) and retry once
}
```

`proof_invalid` can happen when the device clock jumped since the last refresh: a new token resynchronizes it. Retry **once**; a second failure is a real rejection.

## What the client does for you

```mermaid
flowchart TD
    A[authorized request] --> B{Token still fresh?}
    B -- yes --> S[Sign the request with the key]
    B -- no --> C{Key registered?}
    C -- yes --> D[ios/assert: sign a challenge]
    C -- no --> E[generateKey + attestKey with Apple]
    E --> F[ios/attest]
    D -- unknown_key / reattestation_required --> E
    D --> S
    F --> S
```

- **Concurrency:** concurrent requests share one refresh; a request is never signed with a key its token is not bound to.
- **Lost responses:** a key can only be attested once. If the response to `ios/attest` is lost, the client retries with the same attestation, and then falls back to refreshing with the key.
- **Apple unavailable:** on `DCError.serverUnavailable` it keeps the key and retries later, instead of creating a new key (which would cost another call to Apple).
- **Clock:** proof timestamps use the server's clock, derived from `expiresAt - expiresIn` in each token response.

## Simulator and CI

The Simulator cannot use App Attest. Give debug builds a [debug token](/app-check-lib/guide/testing/#debug-tokens):

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

Never compile a debug token into a release build.

## Builds and environments

| Build | App Attest environment | Server setting |
| --- | --- | --- |
| Run from Xcode | development | `allowDevelopment: true` (development server only) |
| TestFlight | production | production configuration |
| App Store | production | production configuration |
| Simulator | not available | debug token |

Tokens from development keys are refused by servers without `allowDevelopment`, even if they share a secret.

## Rolling out

Apple recommends introducing App Attest gradually, because a large burst of new keys can be throttled. Start in [log-only mode](/app-check-lib/guide/production/#roll-out-in-log-only-mode): users get keys over a few days while nothing is blocked yet.
