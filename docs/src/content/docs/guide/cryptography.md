---
title: Keys, certificates, and trust
description: How public/private keys work, what Apple and Google root certificates are, how certificate chains verify, and why attackers cannot forge attestations or proofs.
---

App attestation relies on two simple ideas from public-key cryptography: **asymmetric key pairs** (a key that signs and a matching key that verifies) and **certificate chains** anchored in **Apple and Google root certificates**. This page explains how they fit together and why every common forgery attempt fails.

## Private key and public key

Unlike a password or an API key—where both sides share the same secret—asymmetric cryptography generates a mathematically linked **pair** of keys (this library uses **ECDSA on the P-256 curve**):

- **Private key:** stays secret on the device. It is used to create a **digital signature** over any message.
- **Public key:** shared freely with your server. Anyone holding it can **verify** that a signature was created by the matching private key for that exact message.

```mermaid
flowchart LR
    Msg["Message<br/>(challenge or HTTP request)"] --> Sign["Sign with Private Key<br/>(inside phone hardware)"]
    Sign --> Sig["Digital signature"]
    Msg --> Verify["Verify with Public Key<br/>(on your backend)"]
    Sig --> Verify
    Verify --> Res["Valid only if both the key<br/>and every byte match"]
```

Three properties make this work:

1. **One-way relationship:** computing the public key from the private key is instant, but computing the private key from the public key—or from millions of signatures—is mathematically infeasible.
2. **Message binding:** changing even a single byte of the message (for example changing `/orders/1` to `/orders/2`, or altering the JSON body) makes verification fail immediately.
3. **No shared secret on the server:** your backend only ever stores the device's **public key**. Even if someone reads your entire database, they still cannot sign requests as that device.

### Why the private key must live in hardware

If an app generated a normal private key in software (saved in app preferences or memory), an attacker on a rooted phone or emulator could extract the key file and run it from a bot server.

Instead, iOS (**Secure Enclave**) and Android (**TEE** or **StrongBox**) generate the private key *inside an isolated hardware chip*. The chip exposes only one operation to the app: *"here is a hash, sign it."* There is no instruction to read or export the private key bytes out of the chip.

## What is a certificate?

A public key by itself proves only *"whoever signed this message holds the matching private key."* It does **not** prove *who* generated that key—an attacker on a laptop can generate a P-256 key pair in one millisecond.

A **certificate** solves that problem. It is a structured document containing:

1. A **public key** (the subject's key),
2. **Claims** about that key (which app created it, whether the chip is genuine hardware, whether the bootloader is locked, the challenge hash), and
3. A **signature** over all of those fields, made by a trusted **issuer's private key**.

Because the signature covers both the public key and the claims, nobody can edit a claim (such as replacing the package name or challenge) without invalidating the issuer's signature.

## Apple and Google root certificates

How does your backend know it can trust the issuer that signed the certificate? By following a **certificate chain** up to a **root certificate** that your backend already trusts before any request arrives.

- **Apple App Attest Root CA:** Apple's top-level root certificate for App Attest.
- **Google Hardware Attestation Root CAs:** Google's published root certificates for Android Key Attestation (and Google's signing/encryption keys for Play Integrity).

These root certificates are **pinned (hardcoded) inside `@chillcrab/app-check`**. Your backend never trusts a root certificate sent by the client—if a client includes a root in its chain, the library discards it and checks only against the pinned Apple or Google roots.

```mermaid
flowchart TB
    Root["Pinned Root CA<br/>(Apple or Google, hardcoded in library)"]
    Inter["Intermediate CA Certificate<br/>(signed by Root CA)"]
    Attest["Device / Batch Attestation Certificate<br/>(signed by Intermediate CA)"]
    Leaf["Leaf Certificate: Your App's Key<br/>+ App ID, Boot State, Challenge<br/>(signed by Device Attestation Key)"]

    Root -- "verifies signature of" --> Inter
    Inter -- "verifies signature of" --> Attest
    Attest -- "verifies signature of" --> Leaf
```

When your server receives an attestation, it checks every link in order:

1. Does the **Pinned Root CA's public key** verify the signature on the **Intermediate CA**?
2. Does the **Intermediate CA's public key** verify the next certificate, down to the **Leaf certificate**?
3. Are all certificates within their validity dates, and is none of them on Google's **revocation list** (Android)?
4. Do the claims inside the Leaf certificate match **your** app (`teamId` + `bundleId` on iOS; `packageName` + `certificateSha256Digests` on Android), a locked/verified device, and **the exact fresh challenge** your server just issued?

If every step passes, your backend now has cryptographic proof—vouched for by Apple or Google—that this exact public key lives inside genuine hardware running your genuine app.

:::note[What about Play Integrity?]
Play Integrity uses the same public-key idea in a different envelope: Google Play signs (and encrypts) a JSON verdict with Google's keys. Your server verifies Google's signature locally with your `responseKeys` (or through Google's `decodeIntegrityToken` API) and checks that the verdict's `requestHash` matches `hash(challenge + device public key)`. Enabling `hardwareKey` adds the hardware certificate chain above as well.
:::

## How attackers try to forge it—and why each fails

| Attack attempt | What the attacker tries | Why it fails |
| --- | --- | --- |
| **Forge a signature** | Guess or fake a signature for a real device's public key without having the private key | Breaking ECDSA P-256 requires solving the elliptic-curve discrete logarithm problem, which is computationally infeasible. |
| **Create a fake certificate chain** | Generate their own root CA, mint a leaf certificate claiming your app ID and challenge, and send it | The library ignores client-supplied roots and verifies the chain strictly against the **pinned Apple / Google Root CAs**. Their root is rejected with `attestation_rejected`. |
| **Tamper with a real certificate** | Take a valid certificate from another app or an old challenge and edit the app ID or challenge inside it | Editing any byte breaks the parent CA's signature over the leaf certificate. Verification fails immediately. |
| **Replay a real attestation** | Capture a genuine phone's `ios/attest` or `android/*` payload and send it again | Every attestation must bind a random, server-signed `challenge` that expires in 5 minutes and is marked used atomically on first use (`invalid_challenge`). |
| **Steal a valid `X-App-Check` token** | Extract the JWT from network traffic or memory and call your API from a script | The token contains the device's `publicKey`. Every API request also requires `X-App-Check-Proof`, signed by the matching hardware private key. Without the phone's chip, the token cannot be used (`proof_invalid`). |
| **Modify or replay a signed API request** | Intercept a valid request and change the path, JSON body, or `Authorization` user token, or resend it | `X-App-Check-Proof` signs the host, method, path+query, timestamp, nonce, SHA-256 of the raw body, and SHA-256 of `Authorization`. Any change breaks the signature; proofs expire after 60 s and `oneTimeProofs` blocks exact resends. |
| **Use a leaked Android factory keybox** | Load a leaked manufacturer attestation key onto a rooted device to mint hardware certificates | The library checks Google's **revocation list** automatically. For the strongest protection, enable `requireRemoteProvisioning` (key attestation) or `MEETS_STRONG_INTEGRITY` (Play Integrity), which only accept short-lived, per-device remotely provisioned keys. |

## Putting it together in one flow

```mermaid
sequenceDiagram
    autonumber
    participant Device as Phone Hardware (Private Key)
    participant CA as Apple / Google (Root CA)
    participant Server as Your Backend (Pinned Root CA)

    Server-->>Device: 1. Fresh one-time challenge
    Device->>CA: 2. Hardware proves key + app + challenge
    CA-->>Device: 3. Signed certificate chain
    Device->>Server: 4. Certificate chain + challenge
    Server->>Server: 5. Verify chain up to Pinned Root CA<br/>Save device Public Key, issue JWT token
    Server-->>Device: 6. Short-lived token (embeds Public Key)
    Device->>Server: 7. API request + token + Private Key signature
    Server->>Server: 8. Verify token & check signature with Public Key<br/>(no DB lookup, no call to Apple/Google)
```

Want to see the same process as a quick visual story without the cryptographic terms? Read [A real-world story](/app-check-lib/guide/story/).
