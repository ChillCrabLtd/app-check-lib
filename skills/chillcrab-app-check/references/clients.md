# Client reference

The reference clients implement the whole protocol: challenges, attestation, refresh, request signing, retries, clock synchronization and key replacement. Copy them; do not reimplement them.

## iOS (Swift)

1. Copy `node_modules/@chillcrab/app-check/examples/ios/AppCheckClient.swift` into the app target. It needs iOS 15+ and nothing outside the SDK.
2. Add the **App Attest** capability to the target (and to the App ID in the Apple Developer portal).
3. Create one client and sign each request after setting its body and `Authorization` header:

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: url)
request.httpMethod = "POST"
request.httpBody = body
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization")
request = try await appCheck.authorized(request) // adds X-App-Check and X-App-Check-Proof
```

4. On HTTP 401 with an error code starting with `token_`, or `proof_invalid`: `await appCheck.invalidateToken()`, authorize again, retry once.
5. Simulator and CI cannot attest. In `#if DEBUG` only, use `AppCheckClient(baseURL:provider: .debug(token:))` with a token from the development server's `debugTokens`, e.g. read from the scheme's environment variables.

Builds from Xcode attest in Apple's development environment: the development server needs `ios.allowDevelopment: true`. TestFlight and App Store builds are production.

If the app already has a networking layer, call `authorized(_:)` (or `headers(host:method:pathAndQuery:body:authorization:)`) at the point where the final request is built, after authentication headers are added.

## Android (Kotlin)

1. Copy `examples/android/AppCheckClient.kt` and, for Play Integrity, `examples/android/PlayIntegrity.kt` into the app; change their `package` line. minSdk 24.
2. Play Integrity only: add `implementation("com.google.android.play:integrity:1.4.0")` (or later), turn the API on in Play Console → App integrity and link a Cloud project.
3. Build the client to match the server's Android flow:

| Server | Client |
| --- | --- |
| `playIntegrity` with `responseKeys` and `hardwareKey: {}` | `AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true))` |
| `playIntegrity` with `googleApi` and `hardwareKey: {}` | `Attestation.PlayIntegrity(StandardPlayIntegrity(context, cloudProjectNumber), attestKey = true)` |
| `keyAttestation` | `Attestation.KeyAttestation` |
| `requireStrongBox: true` | add `strongBox = true` |

4. Every client method blocks: call it off the main thread (a coroutine on `Dispatchers.IO`, an executor).
5. With OkHttp, sign in a **network interceptor** (so retries and redirects are signed for their real URL), after an application interceptor or `Authenticator` has set `Authorization`. The exact interceptor is in the header comment of `AppCheckClient.kt`; copy it.
6. On HTTP 401 with `token_*` or `proof_invalid`: `appCheck.invalidateToken()` and retry once.
7. Emulators cannot attest. Pass `debugToken` only when `BuildConfig.DEBUG`, from a `buildConfigField` that release builds leave empty.

The server's `certificateSha256Digests` must hold the SHA-256 of the **app signing key** (Play Console → App integrity → App signing), plus the debug keystore's on the development server only:

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

## Other client stacks

Flutter, React Native and similar need a native module for the device part (App Attest via `DCAppAttestService`; Android Keystore and Play Integrity). Port the reference clients rather than designing anew; the protocol details that must match byte for byte are:

- Proof message: lines `app-check-proof:v1`, canonical host (lower case, no trailing dot, no port 80/443), upper-case method, path with query as sent, Unix timestamp in **server** time (`expiresAt - expiresIn` from token responses gives the offset), nonce (16 random bytes, base64url), body SHA-256 (base64), and base64url SHA-256 of the trimmed `Authorization` header (empty string when absent), joined by `\n`.
- Header: `X-App-Check-Proof: <timestamp>.<nonce>.<bodyDigest>.<signature>`; iOS signature = base64 App Attest assertion with `clientDataHash = SHA256(message)`; Android = base64 ECDSA-SHA256 by the device key.
- Play Integrity nonce / request hash: `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ SubjectPublicKeyInfo))`.
- The test vector in the comments of both reference clients checks an implementation.
