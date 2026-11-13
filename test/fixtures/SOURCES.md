# Sources of the real-world test data

Where the test fixtures and the certificates built into the library come from. All links were
checked on 2026-12-04, and every fixture was compared byte for byte with its upstream copy.

## Apple App Attest sample

[`apple-attestation-sample.json`](apple-attestation-sample.json): a real attestation object made by
a device and certified by Apple.

- Source: Apple, *Attestation Object Validation Guide*, section "Example setup":
  https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
- Copied from the guide: `teamId`, `bundleId`, `challenge`, `keyId`, `attestation`.
- Added for the tests:
  - `expectedNonce`: the nonce that the guide's validation steps compute.
  - `validAt`: a moment when the sample's certificates are valid, used as the verification time.
- Used by `test/apple.test.ts` and `scripts/smoke.mjs`.

## Android key attestation chains

[`android-key-attestation/`](android-key-attestation/): certificate chains captured from real
devices, each with the contents Google's verifier expects to read from it (`.json`).
RKP: Remote Key Provisioning.

- Source: the test data of Google's reference verifier, https://github.com/android/keyattestation
- Copied unmodified at commit
  [`bc8737c`](https://github.com/android/keyattestation/tree/bc8737c33470dcba53042512e0290ae9e059e086/testdata)
  (2026-09-18). The path `testdata/<device>/<sdk>/<name>` becomes `<device>_<sdk>_<name>`.
- License: Apache 2.0, Copyright Google LLC; see [`NOTICE.md`](android-key-attestation/NOTICE.md).
- Used by `test/android.test.ts` and `scripts/smoke.mjs`.

| Local file | Device | Provisioning, root | Upstream (`.pem` / `.json`) |
| --- | --- | --- | --- |
| `blueline_sdk28_TEE_EC_NONE` | Pixel 3, Android 9 | factory, RSA root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/blueline/sdk28/TEE_EC_NONE.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/blueline/sdk28/TEE_EC_NONE.json) |
| `sony-xperia10-iii_sdk33_TEE_EC` | Sony Xperia 10 III, Android 13 | factory, RSA root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/sony-xperia10-iii/sdk33/TEE_EC.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/sony-xperia10-iii/sdk33/TEE_EC.json) |
| `akita_sdk34_TEE_EC_NONE` | Pixel 8a, Android 14 | RKP, RSA root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/akita/sdk34/TEE_EC_NONE.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/akita/sdk34/TEE_EC_NONE.json) |
| `caiman_sdk36_TEE_EC_RKP` | Pixel 9 Pro, Android 16 | RKP, RSA root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/caiman/sdk36/TEE_EC_RKP.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/caiman/sdk36/TEE_EC_RKP.json) |
| `tegu_sdk36_TEE_EC_2026_ROOT` | Pixel 9a (preproduction), Android 16 | RKP, 2026 P-384 root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/tegu/sdk36/TEE_EC_2026_ROOT.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/tegu/sdk36/TEE_EC_2026_ROOT.json) |
| `frankel_sdk37_TEE_EC_2026` | Android 17 device | RKP, 2026 P-384 root | [pem](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/frankel/sdk37/TEE_EC_2026.pem) / [json](https://github.com/android/keyattestation/blob/bc8737c33470dcba53042512e0290ae9e059e086/testdata/frankel/sdk37/TEE_EC_2026.json) |

Upstream replaced the `frankel` capture with a newer one in commit
[`c391708`](https://github.com/android/keyattestation/commit/c391708adccdeff0ac12f51e81cebfe5de42a017)
(2026-11-16). The copy here is the earlier capture, so compare against `bc8737c`, not `main`.

## Certificates built into the library

| Certificate | In | Source |
| --- | --- | --- |
| Apple App Attestation Root CA | `src/apple/root-ca.ts` | https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem (listed at https://www.apple.com/certificateauthority/private/) |
| Google hardware attestation roots (RSA, and the 2026 P-384 root) | `src/android/roots.ts` | https://android.googleapis.com/attestation/root (documented at https://developer.android.com/privacy-and-security/security-key-attestation) |
| Attestation certificate status list (revocations) | fetched at runtime, `src/android/revocation.ts` | https://android.googleapis.com/attestation/status |

## Play Integrity

There is no real Play Integrity token in the tests. Real tokens are encrypted with each app's own
keys, and no public sample exists. `createFakePlayIntegrity` in `test/helpers.ts` generates tokens
in Google's format instead: a JWE (A256KW + A256GCM) wrapping a JWS (ES256), holding the verdict
fields Google documents.

- Token decryption and verification: https://developer.android.com/google/play/integrity/classic#decrypt-verify
- Verdict format: https://developer.android.com/google/play/integrity/verdicts
- Standard requests: https://developer.android.com/google/play/integrity/standard
