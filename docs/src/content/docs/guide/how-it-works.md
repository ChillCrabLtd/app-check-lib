---
title: How it works
description: How Apple App Attest, Google Play Integrity, and Android key attestation prove requests come from your genuine mobile app on a real device.
---

This page explains, without assuming any security background, how your backend can tell your real app apart from everything else that calls it. It covers the three technologies the library is built on, Apple App Attest, Google Play Integrity and Android key attestation, and how the library turns them into a check on every API request.

## The problem

Your mobile app talks to your API over the internet. So can anyone else:

- a script that replays requests copied from the app's network traffic,
- a modified copy of your app, repackaged with cheats or ads,
- a bot farm running your app on emulators,
- someone who pulled the API key out of your app's binary.

An API key or a hidden "secret" in the app does not stop any of these. Whatever ships inside the app can be extracted, and once extracted it can be used from anywhere.

What you want is for the request itself to prove: **"I come from the genuine app, published by you, running on a real, unmodified device."**

## The idea: let the phone's hardware vouch

Modern phones have a small, isolated chip, or an isolated area of the main chip, that even the phone's own operating system cannot read:

- the **Secure Enclave** on iPhones and iPads,
- the **TEE** (Trusted Execution Environment) or a **StrongBox** secure element on Android.

It can create a cryptographic key whose private half never leaves the chip. Apps can ask it to sign data, but nobody can copy the key out, not even someone with full control of the phone.

The second ingredient is a trusted third party, Apple or Google, that has checked the chip and the app and is willing to say so in a signed statement. That signed statement is an **attestation**.

:::tip[An analogy]
Think of a notary. The phone's chip is a person with a fingerprint that cannot be faked (the key). Apple or Google is the notary who checks that person's ID once and stamps a document: "this fingerprint belongs to the real app X on a genuine device". From then on, a fresh fingerprint on each letter (a signature on each request) is enough to know who wrote it.
:::

## Apple App Attest (iOS)

App Attest is part of Apple's DeviceCheck framework.

```mermaid
sequenceDiagram
    autonumber
    participant App as Your iOS app
    participant SE as Secure Enclave
    participant Apple as Apple servers
    participant API as Your backend
    App->>SE: Create a new key
    App->>API: Ask for a challenge
    API-->>App: challenge (random, expires in 5 minutes)
    App->>Apple: Attest this key for this challenge
    Apple->>SE: Check the device and the app
    Apple-->>App: Attestation: certificate chain signed by Apple
    App->>API: keyId + challenge + attestation
    API->>API: Check Apple's signature, app ID, challenge
    API-->>App: Token
```

**What Apple's attestation proves:**

- The key lives in the Secure Enclave of a **genuine Apple device**.
- The key was created by **your app**: Apple writes your App ID (`<Team ID>.<bundle ID>`) into it. A re-signed or modified app has a different identity, or no valid attestation at all.
- It is **fresh**: it includes a hash of the challenge your server just issued, so an old attestation cannot be replayed.

**After that**, the app does not go back to Apple. It signs data with the same key ("assertions"), and each signature carries a counter that only goes up, so an old signature cannot be sent again.

Apple keeps two environments. Builds run from Xcode attest in the **development** environment, while App Store, TestFlight and ad hoc builds attest in **production**. The library refuses development keys unless you allow them (`ios.allowDevelopment`).

:::note[What App Attest cannot do]
It proves which app and which device. It does not prove that the app is running untouched at this moment: on a jailbroken device, an attacker can still drive your genuine app (for example with a hooking tool) and make it sign what they want. Rate limits per device and checks in your business logic remain necessary.
:::

## Google Play Integrity (Android)

Play Integrity is a Google Play service. The app asks Google Play on the device for an **integrity verdict**: a token signed and encrypted by Google that describes the app and the device.

```mermaid
sequenceDiagram
    autonumber
    participant App as Your Android app
    participant KS as Android Keystore
    participant Play as Google Play
    participant API as Your backend
    App->>API: Ask for a challenge
    API-->>App: challenge
    App->>KS: Create a device key
    App->>Play: Request a verdict for hash(challenge + device key)
    Play-->>App: Integrity token (signed and encrypted by Google)
    App->>API: challenge + token + public key + signature
    API->>API: Decrypt and check the verdict, the hash and the signature
    API-->>App: Token + keyId
```

**What the verdict says:**

| Verdict field | Meaning | Default policy |
| --- | --- | --- |
| `appRecognitionVerdict` | `PLAY_RECOGNIZED`: the exact binary Google Play distributed. `UNRECOGNIZED_VERSION`: your package and certificate, but a build Play has never seen | `PLAY_RECOGNIZED` only |
| App signing certificate | The SHA-256 of the key the app was signed with | Must be yours |
| `deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY`: a genuine, Play-certified Android device. `MEETS_STRONG_INTEGRITY`: plus hardware-backed boot integrity and a recent security patch. `MEETS_BASIC_INTEGRITY`: may be rooted or unlocked | `MEETS_DEVICE_INTEGRITY` |
| `appLicensingVerdict` | Installed or bought from Google Play | Not required |
| Request hash or nonce | What the app asked the verdict for | Must match this challenge and this device key |

The library binds the verdict to **both** the server's challenge and the app's device key: the app asks Play for a verdict over `hash(challenge + public key)`. A verdict obtained on one phone cannot be reused for a key held somewhere else.

**Two ways to decode the token.** Google encrypts verdicts. Your server can decrypt *classic* requests itself with the **response keys** you download from Play Console (no call to Google). Alternatively, Google's `decodeIntegrityToken` API decodes both classic and *standard* requests, using a Google Cloud service account.

**Quota.** Each verdict costs one request from the app's daily Play Integrity quota (10,000 by default). That is why the device attests once and then refreshes tokens with its key, for free.

:::caution[Turn on hardwareKey]
Play Integrity vouches for the app and the device, but not for where the app's key is stored. With `playIntegrity.hardwareKey`, the app also sends the key's hardware certificate (see the next section), so the server knows the key cannot be copied off the device. It is recommended for production.
:::

## Android key attestation

Android devices with secure hardware can prove facts about a key using that **hardware alone**, without Google Play and without any network call. The feature exists since Android 7; the reference Android client targets the same `minSdk 24`.

When the app creates a key in the Android Keystore with an *attestation challenge*, the TEE or StrongBox issues a **certificate chain** for it:

```mermaid
flowchart LR
    Root["Google hardware<br/>attestation root"] --> Inter["Intermediate CA<br/>(Google or manufacturer)"]
    Inter --> Attest["Device attestation key<br/>(factory or Remote Key Provisioning)"]
    Attest --> Leaf["Your app's key<br/>+ key description"]
```

The leaf certificate carries a **key description**, written by the secure hardware:

- the **challenge** the app passed in (freshness),
- the **package name and signing certificate digest** of the app that created the key,
- the **verified boot state**: is the bootloader locked, and is the OS the one the manufacturer signed,
- the **security level**: TEE or StrongBox (a software key is refused),
- the OS **patch level**.

The server checks the chain up to Google's published root certificates. It works offline and has no quota. It also works on devices without Google Play, which is why it is the right choice for apps distributed outside the Play Store.

:::caution[Leaked keyboxes]
Older devices got their attestation key at the factory ("keybox"), and some of those keys have leaked. Until Google revokes a leaked key, its holder can forge attestations. The library checks Google's revocation list. For the strongest guarantee, `requireRemoteProvisioning` only accepts keys issued through Remote Key Provisioning, which Google issues for a short time and can revoke per device. Older devices without it are then refused.
:::

## Which one to use

| | App Attest | Play Integrity | Key attestation |
| --- | --- | --- | --- |
| Platform | iOS 14+ (the client example targets iOS 15+) | Android with Google Play | Android, with or without Google Play |
| Who vouches | Apple | Google Play | The device's secure hardware, certified by Google |
| Proves the app | Team ID + bundle ID | Package + signing certificate + exact Play binary | Package + signing certificate |
| Proves the device | Genuine Apple device | Play-certified, unmodified device | Locked bootloader, verified OS |
| Network call per attestation | Apple | Google Play (and Google's API with `googleApi`) | None |
| Quota | No per-app quota, but Apple may throttle large bursts of new keys: roll out gradually | Daily quota (10,000 by default) | None |
| Configure | `ios` | `android.playIntegrity` | `android.keyAttestation` |

On Android you configure **exactly one** of the two flows. If both were accepted, an attacker would simply pick the easier one.

## What the library adds: one attestation, then cheap checks

Asking Apple or Google on every request would be slow and would exhaust quotas. The library attests a device **once**, then gives it a short-lived **token**, and asks for a **signature** on each request.

### Step 1: attest once

The app gets a challenge from your server and attests its new key, as in the diagrams above. The server stores the device's public key (a **key record**) and answers with a **token**: a signed JWT valid for one hour by default.

### Step 2: refresh with a signature

When the token expires, the app does not attest again. It signs a new challenge with its key (`ios/assert` or `android/assert`) and gets a new token. That needs no call to Apple or Google. Every few weeks (`reattestAfterSeconds`), or whenever your policy changes, the server asks for a full attestation again.

### Step 3: every API request is signed

The token alone would be a bearer secret: copy it and use it elsewhere. So each request also carries a **proof**: a signature, by the device key, over the request itself.

```mermaid
sequenceDiagram
    participant App as Your app
    participant API as Your backend
    App->>App: Sign host, method, path, time, nonce,<br/>body hash and Authorization header
    App->>API: Request + X-App-Check (token) + X-App-Check-Proof
    API->>API: 1. Check the token signature (no storage)
    API->>API: 2. Check the proof against the key in the token
    API->>API: 3. Compare the body with its signed hash
    API-->>App: Your API's answer
```

The token names the device's public key, so checking the proof needs no database lookup. A request captured on the network cannot be changed (another path, body or account) without breaking the signature, and it expires after about a minute. `oneTimeProofs` refuses even an exact resend within that minute.

```mermaid
stateDiagram-v2
    [*] --> NoKey
    NoKey --> Registered: attest (Apple / Google / hardware)
    Registered --> HasToken: token issued
    HasToken --> HasToken: API requests, each signed
    HasToken --> Registered: token expired, refresh with a signature
    Registered --> NoKey: unknown_key or reattestation_required
```

## What it protects against

| Threat | Stopped? | How |
| --- | --- | --- |
| Scripts and bots calling your API directly | Yes | No attestation, no token |
| A modified or repackaged app | Yes | Its signing identity is not yours |
| Emulators, simulators, bot farms on virtual devices | Yes | They cannot attest (use debug tokens for your own testing) |
| Replaying an attestation or a refresh | Yes | Challenges are signed, expire and are used once |
| A token copied off the device | Yes | Requests must be signed by the hardware key |
| A captured request sent again, or altered | Yes | Signature over the whole request; `oneTimeProofs` for exact resends |
| Your genuine app driven by a hooking tool on a jailbroken or rooted device | Partly | Attestation proves app and device, not runtime integrity. Limit by `caller.deviceId`, check business rules |
| An Android device with a leaked, unrevoked keybox | Partly | Revocation list; `requireRemoteProvisioning` or `MEETS_STRONG_INTEGRITY` close it |
| Play Integrity without `hardwareKey`, key extracted after one good verdict | No | Turn on `hardwareKey` |

App attestation raises the cost of abuse a lot. It is not a replacement for authentication, authorization and rate limits: keep those, and use `caller.deviceId` as one more signal.

## Glossary

| Term | Meaning |
| --- | --- |
| Challenge | A random value from your server, valid for 5 minutes, used once. Proves an attestation or signature is fresh. |
| Attestation | A signed statement by Apple, Google or the device's hardware about a key, an app and a device. |
| Device key | A P-256 key created in the device's secure hardware. Its private half never leaves the device. |
| Key record | What the server stores per device key: the public key and what the attestation established. |
| Token | A short-lived JWT the server issues after an attestation or a refresh. Sent as `X-App-Check`. |
| Proof | A signature by the device key over one API request. Sent as `X-App-Check-Proof`. |
| Debug token | A secret that development builds on simulators and emulators exchange for a token. Never in production. |
