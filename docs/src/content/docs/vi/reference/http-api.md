---
title: "Giao thức HTTP"
description: "Định dạng truyền tải cho các route trao đổi, phản hồi token và chữ ký proof của request khi bạn triển khai client bằng ngôn ngữ hoặc framework khác."
---

Tài liệu này mô tả chính xác dữ liệu mà các client tham khảo gửi đi, phục vụ khi bạn cần viết client bằng ngôn ngữ hoặc framework khác (Flutter, React Native, Kotlin Multiplatform…). Phần việc trên thiết bị — tạo khóa và gọi App Attest hoặc Play Integrity — bắt buộc phải thực hiện ở tầng native. Mọi phần còn lại chỉ là HTTPS và JSON thuần túy.

Các client tham khảo chính là phiên bản thực thi trực tiếp của trang này: [Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift), [Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt).

## Quy ước chung

- Mọi route trao đổi đều là `POST <base>/<route>` với body là một đối tượng JSON, trong đó `<base>` là đường dẫn bạn gắn trên backend (ví dụ `https://api.example.com/app-check`).
- Dữ liệu nhị phân được mã hóa **base64** (chuẩn hoặc URL-safe, có hoặc không có padding đều được).
- Thành công trả về `200` với body JSON. Thất bại trả về mã 4xx hoặc 5xx với `{ "error": { "code": "…", "message": "…" } }`: xem [mã lỗi](/app-check-lib/vi/reference/errors/).
- Challenge là chuỗi **không cần giải mã (opaque)**: dùng nguyên chuỗi như khi nhận được. Khi tài liệu nói "ký trên challenge", nghĩa là ký trên các byte UTF-8 của nó.

## Phản hồi cấp token

Mọi route cấp token đều trả về:

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| Trường | Ý nghĩa |
| --- | --- |
| `token` | Gửi trong header `X-App-Check` trên các request API |
| `expiresIn` | Số giây còn lại cho đến khi hết hạn. Nên làm mới trước vài phút |
| `expiresAt` | Thời gian Unix tính bằng giây. **Đồng hồ máy chủ = `expiresAt - expiresIn`**: dùng giá trị này để tính timestamp cho proof |
| `keyId` | Chỉ có ở các lần chứng thực Android: mã định danh khóa thiết bị dùng cho các lần gọi `android/assert` về sau |

## `challenge`

Request: `{}`. Phản hồi: `{ "challenge": "…", "expiresIn": 300 }`. Hãy lấy challenge mới trước mỗi lần chứng thực hoặc làm mới; mỗi challenge chỉ được chấp nhận một lần.

## iOS

### `ios/attest`

```json
{ "keyId": "<từ generateKey>", "challenge": "<challenge>", "attestation": "<base64>" }
```

`attestation` là kết quả của `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))`.

### `ios/assert`

```json
{ "keyId": "<keyId đã chứng thực>", "challenge": "<challenge mới>", "assertion": "<base64>" }
```

`assertion` là `generateAssertion(keyId, clientDataHash: SHA256(challenge))`. Khi gặp `unknown_key` hoặc `reattestation_required`, hãy tạo và chứng thực một khóa mới.

## Android

### `android/play-integrity`

```json
{
  "challenge": "<challenge>",
  "integrityToken": "<Play Integrity token>",
  "publicKey": "<base64 SubjectPublicKeyInfo của khóa thiết bị P-256>",
  "signature": "<base64 chữ ký ECDSA-SHA256 trên challenge bởi khóa thiết bị>",
  "certificateChain": ["<base64 DER, chứng chỉ lá đầu tiên>", "…"],
  "packageName": "com.example.app"
}
```

- Yêu cầu integrity token với nonce (classic) hoặc request hash (standard) đặt bằng
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))`, không padding, trong đó `publicKey` là các byte SubjectPublicKeyInfo. Thư viện export sẵn hàm này dưới tên `playIntegrityRequestHash(challenge, publicKey)`.
- `certificateChain` là bắt buộc khi bật `hardwareKey`: tạo khóa với `setAttestationChallenge(challenge dạng UTF-8)` và gửi `KeyStore.getCertificateChain(alias)`.
- `packageName` là tùy chọn; cần thiết khi dùng `googleApi` nếu máy chủ phục vụ nhiều package.
- Chữ ký có thể ở định dạng DER (như `java.security.Signature` tạo ra) hoặc dạng thô `r ‖ s` (64 byte).

### `android/key-attestation`

```json
{
  "challenge": "<challenge>",
  "certificateChain": ["<base64 DER, chứng chỉ lá đầu tiên>", "…"],
  "signature": "<base64 chữ ký ECDSA-SHA256 trên challenge bởi khóa thiết bị>",
  "packageName": "com.example.app"
}
```

Khóa phải là khóa EC P-256 được tạo trong Keystore với `setAttestationChallenge(challenge dạng UTF-8)`.

### `android/assert`

```json
{ "keyId": "<keyId từ phản hồi chứng thực>", "challenge": "<challenge mới>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<một trong các debugTokens của máy chủ>", "platform": "ios" }
```

Trả về `404` khi máy chủ không cấu hình debug token.

## Các request API

Mỗi request được bảo vệ mang theo hai header:

| Header | Giá trị |
| --- | --- |
| `X-App-Check` | Token |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>` (không cần khi dùng debug token) |

| Thành phần | Giá trị |
| --- | --- |
| `timestamp` | Thời gian Unix tính bằng giây **theo đồng hồ máy chủ** (sai lệch trong vòng 60 giây) |
| `nonce` | 16 byte ngẫu nhiên, base64url không padding (chấp nhận từ 16 đến 64 ký tự) |
| `bodyDigest` | Mã SHA-256 dạng base64 hoặc base64url của chính xác các byte body (hoặc của 0 byte khi không có body), đúng như khi ký |
| `signature` | Xem bên dưới |

Thông điệp đem ký là các dòng sau ghép với nhau bằng `\n`, không có ký tự xuống dòng ở cuối:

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

| Dòng | Quy tắc |
| --- | --- |
| `host` | Chữ thường, không có dấu chấm ở cuối, bỏ cổng nếu là 80 hoặc 443; địa chỉ IPv6 đặt trong ngoặc vuông |
| `METHOD` | Chữ hoa |
| `path and query` | Chính xác như khi gửi, ví dụ `/api/orders?page=2`; không có dấu `?` khi query rỗng |
| `authorizationDigest` | Mã SHA-256 dạng base64url (không padding) của header `Authorization` sau khi bỏ khoảng trắng và tab hai đầu; hoặc của chuỗi rỗng khi không có header này |

**Chữ ký:**

- **iOS:** `base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`.
- **Android:** `base64(ECDSA-SHA256(message dạng UTF-8))` bằng khóa thiết bị (DER hoặc dạng thô `r ‖ s`).

Thư viện export `createProofMessage` và `proofAuthorizationDigest`, còn bộ vector kiểm thử trong [`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) (cũng được lặp lại trong comment của các client) giúp bạn đối chiếu phần cài đặt của mình chính xác tới từng byte.

## Danh sách kiểm tra hành vi của client

- Giữ token gắn liền với đúng khóa tương ứng; không bao giờ ký bằng khóa mà token không ràng buộc.
- Làm mới token vài phút trước `expiresAt`; gộp chung một lượt làm mới cho các request gửi đồng thời.
- Khi gặp `401` với `token_*` hoặc `proof_invalid`: hủy token hiện tại, lấy token mới, ký lại request và thử lại **đúng một lần**.
- Khi gặp `unknown_key` hoặc `reattestation_required`: bỏ khóa cũ, tạo và chứng thực khóa mới.
- Khi gặp `invalid_challenge`: lấy một challenge mới.
- Khi gặp `429`, `503` (`provider_unavailable`) hoặc lỗi mạng: chờ tăng dần (back off) và tôn trọng header `Retry-After`.
- Ký mới cho mỗi lần gửi (kể cả retry và redirect): khi máy chủ bật `oneTimeProofs`, proof gửi lại sẽ bị từ chối.
