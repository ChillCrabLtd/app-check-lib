---
title: Android app
description: Choose between Google Play Integrity and Android key attestation, configure your server, and integrate the Kotlin reference client.
---

Android attests in **one** of two ways, chosen on the server. The reference client, [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) with [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt), supports both (minSdk 24).

## 1. Choose a flow

```mermaid
flowchart TD
    Q1{Is the app installed only<br/>from Google Play?}
    Q1 -- yes --> Q2{Do you want Google's verdict<br/>on the app binary and device?}
    Q1 -- "no (other stores, sideloading,<br/>devices without Google Play)" --> KA[Key attestation<br/>android.keyAttestation]
    Q2 -- yes --> PI[Play Integrity + hardwareKey<br/>android.playIntegrity]
    Q2 -- "no, hardware proof is enough" --> KA
```

| | Play Integrity (`playIntegrity`) | Key attestation (`keyAttestation`) |
| --- | --- | --- |
| Needs Google Play on the device | Yes | No |
| Verifies the exact binary from Play | Yes (`PLAY_RECOGNIZED`) | No: package and signing certificate |
| Device verdict | Google's (`MEETS_DEVICE_INTEGRITY`…) | The hardware's (locked bootloader, verified boot) |
| Calls per attestation | Google Play, plus Google's API with `googleApi` | None |
| Quota | Daily Play Integrity quota | None |

The server accepts exactly one of them. Switching later sends devices registered through the other flow back to attest, automatically.

## 2. The app signing certificate

Both flows check that the app is signed with **your** key. Get the SHA-256 of the **app signing key**: with Play App Signing, that is Google's key, not your upload key.

- Play Console → Test and release → App integrity → **App signing** → App signing key certificate → SHA-256.
- For debug builds, the debug keystore:

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // hex with or without colons, or base64
```

## 3a. Play Integrity

### Play Console

1. Play Console → App integrity → **Play Integrity API**: turn it on and link a Google Cloud project.
2. Choose how the server decodes tokens:

| | `responseKeys` (recommended to start) | `googleApi` |
| --- | --- | --- |
| Decoded by | Your server, locally | Google's `decodeIntegrityToken` |
| Request types | Classic (the client's default) | Classic and standard |
| Setup | Play Console → App integrity → Play Integrity API → Response encryption → download the **decryption** and **verification** keys | A service account in the linked Cloud project |
| Cost | Nothing per decode | Each decode counts against a quota: set `maxDecodesPerMinute` |

### Server

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // or: googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // recommended: the device key must be in secure hardware
  },
},
```

| Option | Default | Notes |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | Add `'UNRECOGNIZED_VERSION'` for sideloaded test builds (development servers) |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` is stricter; `MEETS_BASIC_INTEGRITY` admits rooted devices |
| `requireLicensed` | `false` | Require installation from Play |
| `playProtect` | unset | E.g. `['NO_ISSUES', 'NO_DATA']`; needs the Play Protect response turned on |
| `hardwareKey` | unset | `{}` to require the key's hardware certificate chain (client: `attestKey = true`) |
| `reattestAfterSeconds` | 30 days | How long a key refreshes tokens before a new verdict; each verdict costs quota |
| `checkVerdict` | unset | Extra policy, e.g. on `appAccessRiskVerdict` |

:::tip[Why hardwareKey]
Play Integrity proves the app and the device at the moment of the verdict. It says nothing about where the app keeps its key. With `hardwareKey`, the app also sends the key's certificate chain from the secure hardware, which proves the key cannot be copied off the device and that the device reports the same app and a locked bootloader.
:::

### Client

Add the dependency, copy both Kotlin files into your app (change the package), and create the client:

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // or later
```

```kotlin
// Play Integrity, classic requests, with the hardware certificate chain (server: hardwareKey)
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// Standard requests (server: googleApi)
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. Key attestation

### Server

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // the defaults: TEE or StrongBox, locked and verified boot, revocation list on
},
```

| Option | Default | Notes |
| --- | --- | --- |
| `bootStates` | `['verified']` | Add `'self-signed'` with `selfSignedBootKeys` to accept a custom OS such as GrapheneOS |
| `requireStrongBox` | `false` | Only keys in a StrongBox secure element (client: `strongBox = true`) |
| `requireRemoteProvisioning` | `false` | Only RKP attestation keys; closes the leaked-keybox gap but refuses older devices |
| `minPatchLevel` | unset | Oldest accepted security patch, `YYYYMM` |
| `reattestAfterSeconds` | 30 days | Re-check the device's boot state this often |
| `revocationList` | Google's list | Fetched about once a day and cached in the store; `false` turns it off (not recommended) |
| `checkAttestation` | unset | Extra policy; its context tells you whether the device uses factory or RKP keys |

To decide on `requireRemoteProvisioning`, first measure: log `context.provisioning` in `checkAttestation` (return `true`) for a while and see how many of your users still have factory keys.

### Client

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

No Play Integrity dependency is needed for this flow (you can leave out `PlayIntegrity.kt`).

## 4. Sign API requests

Every method of the client blocks on network, Keystore or Play work: call it from a background thread or dispatcher, never the main thread. With OkHttp, a **network interceptor** signs every attempt, including OkHttp's own retries and redirects:

```kotlin
val client = OkHttpClient.Builder().addNetworkInterceptor { chain ->
    val request = chain.request()
    val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() }
    val url = request.url
    val query = url.encodedQuery?.takeIf { it.isNotEmpty() }
    val pathAndQuery = url.encodedPath + (query?.let { "?$it" } ?: "")
    val host = (if (':' in url.host) "[${url.host}]" else url.host) + ":${url.port}"
    val signed = request.newBuilder()
    if (body != null) signed.method(request.method, body.toRequestBody(request.body?.contentType()))
    appCheck.headers(host, request.method, pathAndQuery, body, request.header("Authorization"))
        .forEach { (name, value) -> signed.header(name, value) }
    chain.proceed(signed.build())
}.build()
```

Set `Authorization` in an application interceptor or an `Authenticator`, so it is in place when the network interceptor signs.

On a 401 whose error code starts with `token_`, or is `proof_invalid`, call `appCheck.invalidateToken()` and retry once.

## What the client does for you

- Generates a P-256 key in the Android Keystore (StrongBox if asked), bound to the challenge when the flow needs a certificate chain.
- Requests the Play Integrity verdict over `hash(challenge + public key)`, so the verdict is tied to this key.
- Stores the `keyId` the server returns, refreshes tokens with `android/assert` (a signature, no quota), and attests again on `unknown_key` or `reattestation_required`.
- Retries transient failures (network, 429, 5xx) with a short backoff.

## Emulators

Emulators cannot pass either flow. Give debug builds a [debug token](/app-check-lib/guide/testing/#debug-tokens):

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```
