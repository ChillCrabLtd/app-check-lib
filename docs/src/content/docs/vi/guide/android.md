---
title: "Ứng dụng Android"
description: "Chọn giữa Google Play Integrity và Android key attestation, cấu hình máy chủ và tích hợp client Kotlin tham khảo."
---

Android chứng thực theo **một** trong hai cách, do máy chủ lựa chọn. Client tham khảo gồm [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) cùng [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt) hỗ trợ cả hai (minSdk 24).

## 1. Chọn luồng chứng thực

```mermaid
flowchart TD
    Q1{"Ứng dụng chỉ được cài<br/>từ Google Play?"}
    Q1 -- có --> Q2{"Bạn có muốn verdict của Google<br/>về file binary và thiết bị?"}
    Q1 -- "không (cửa hàng khác, sideload,<br/>thiết bị không có Google Play)" --> KA["Key attestation<br/>android.keyAttestation"]
    Q2 -- có --> PI["Play Integrity + hardwareKey<br/>android.playIntegrity"]
    Q2 -- "không, chứng thực phần cứng là đủ" --> KA
```

| | Play Integrity (`playIntegrity`) | Key attestation (`keyAttestation`) |
| --- | --- | --- |
| Cần Google Play trên thiết bị | Có | Không |
| Xác minh đúng file binary từ Play | Có (`PLAY_RECOGNIZED`) | Không: kiểm tra package và chứng chỉ ký |
| Đánh giá thiết bị | Của Google (`MEETS_DEVICE_INTEGRITY`…) | Của phần cứng (bootloader khóa, verified boot) |
| Lượt gọi mạng mỗi lần chứng thực | Google Play, cộng API của Google nếu dùng `googleApi` | Không |
| Hạn mức (Quota) | Hạn mức Play Integrity theo ngày | Không |

Máy chủ chỉ chấp nhận đúng một trong hai luồng. Nếu bạn chuyển đổi về sau, các thiết bị đã đăng ký qua luồng cũ sẽ tự động được đưa về chứng thực lại.

## 2. Chứng chỉ ký ứng dụng

Cả hai luồng đều kiểm tra ứng dụng có được ký bằng khóa của **bạn** hay không. Hãy lấy mã SHA-256 của **app signing key**: khi dùng Play App Signing, đó là khóa của Google, không phải upload key của bạn.

- Play Console → Test and release → App integrity → **App signing** → App signing key certificate → SHA-256.
- Với các bản debug, lấy từ debug keystore:

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // dạng hex có hoặc không có dấu hai chấm, hoặc base64
```

## 3a. Play Integrity

### Play Console

1. Play Console → App integrity → **Play Integrity API**: bật dịch vụ và liên kết một dự án Google Cloud.
2. Chọn cách máy chủ giải mã token:

| | `responseKeys` (khuyến nghị khi bắt đầu) | `googleApi` |
| --- | --- | --- |
| Giải mã bởi | Máy chủ của bạn, cục bộ | API `decodeIntegrityToken` của Google |
| Loại request | Classic (mặc định của client) | Classic và standard |
| Thiết lập | Play Console → App integrity → Play Integrity API → Response encryption → tải về khóa **decryption** và **verification** | Một service account trong dự án Cloud đã liên kết |
| Chi phí / hạn mức | Không tốn gì mỗi lần giải mã | Mỗi lần giải mã tính vào hạn mức: hãy đặt `maxDecodesPerMinute` |

### Máy chủ

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // hoặc: googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // khuyến nghị: khóa thiết bị phải nằm trong phần cứng bảo mật
  },
},
```

| Tùy chọn | Mặc định | Ghi chú |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | Thêm `'UNRECOGNIZED_VERSION'` cho các bản build thử cài ngoài (trên máy chủ phát triển) |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` chặt hơn; `MEETS_BASIC_INTEGRITY` cho phép cả thiết bị đã root |
| `requireLicensed` | `false` | Yêu cầu ứng dụng phải được cài đặt từ Play |
| `playProtect` | không đặt | Ví dụ `['NO_ISSUES', 'NO_DATA']`; cần bật phản hồi Play Protect |
| `hardwareKey` | không đặt | Đặt `{}` để yêu cầu chuỗi chứng chỉ phần cứng của khóa (phía client: `attestKey = true`) |
| `reattestAfterSeconds` | 30 ngày | Thời gian một khóa được làm mới token trước khi cần verdict mới; mỗi verdict tốn một lượt hạn mức |
| `checkVerdict` | không đặt | Chính sách bổ sung, ví dụ kiểm tra `appAccessRiskVerdict` |

:::tip[Tại sao cần hardwareKey]
Play Integrity chứng minh ứng dụng và thiết bị ở thời điểm cấp verdict. Nó không nói gì về nơi ứng dụng cất giữ khóa. Khi bật `hardwareKey`, ứng dụng còn gửi kèm chuỗi chứng chỉ phần cứng của khóa, chứng minh khóa không thể bị sao chép khỏi thiết bị và chính phần cứng cũng xác nhận cùng ứng dụng đó cùng bootloader đang khóa.
:::

### Client

Thêm dependency, sao chép cả hai file Kotlin vào ứng dụng (đổi tên package) và khởi tạo client:

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // hoặc mới hơn
```

```kotlin
// Play Integrity, request dạng classic, kèm chuỗi chứng chỉ phần cứng (máy chủ: hardwareKey)
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// Request dạng standard (máy chủ: googleApi)
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. Key attestation

### Máy chủ

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // mặc định: TEE hoặc StrongBox, bootloader khóa và verified boot, bật danh sách thu hồi
},
```

| Tùy chọn | Mặc định | Ghi chú |
| --- | --- | --- |
| `bootStates` | `['verified']` | Thêm `'self-signed'` cùng `selfSignedBootKeys` để chấp nhận hệ điều hành tùy biến như GrapheneOS |
| `requireStrongBox` | `false` | Chỉ chấp nhận khóa trong chip bảo mật StrongBox (phía client: `strongBox = true`) |
| `requireRemoteProvisioning` | `false` | Chỉ chấp nhận khóa chứng thực RKP; bịt kín lỗ hổng keybox bị rò rỉ nhưng từ chối thiết bị cũ |
| `minPatchLevel` | không đặt | Mức bản vá bảo mật cũ nhất được chấp nhận, định dạng `YYYYMM` |
| `reattestAfterSeconds` | 30 ngày | Chu kỳ kiểm tra lại trạng thái khởi động của thiết bị |
| `revocationList` | Danh sách của Google | Tải về khoảng mỗi ngày một lần và lưu cache trong store; đặt `false` để tắt (không khuyến nghị) |
| `checkAttestation` | không đặt | Chính sách bổ sung; context cho biết thiết bị đang dùng khóa nạp từ nhà máy hay khóa RKP |

Để quyết định có bật `requireRemoteProvisioning` hay không, hãy đo lường trước: ghi log `context.provisioning` trong `checkAttestation` (trả về `true`) một thời gian để xem có bao nhiêu người dùng của bạn vẫn dùng khóa nhà máy.

### Client

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

Luồng này không cần dependency Play Integrity (bạn có thể bỏ qua file `PlayIntegrity.kt`).

## 4. Ký các request API

Mọi phương thức của client đều chạy đồng bộ (blocking) qua mạng, Keystore hoặc Play: hãy gọi từ luồng nền hoặc dispatcher nền, tuyệt đối không gọi trên main thread. Với OkHttp, dùng một **network interceptor** sẽ ký cho mọi lượt gửi, kể cả các lần retry và redirect tự động của OkHttp:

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

Hãy gắn `Authorization` trong application interceptor hoặc `Authenticator`, để header này đã có sẵn khi network interceptor tiến hành ký.

Khi gặp mã 401 có mã lỗi bắt đầu bằng `token_`, hoặc là `proof_invalid`, hãy gọi `appCheck.invalidateToken()` và thử lại đúng một lần.

## Client làm giúp bạn những gì

- Tạo khóa P-256 trong Android Keystore (StrongBox nếu yêu cầu), gắn với challenge khi luồng cần chuỗi chứng chỉ.
- Yêu cầu Play Integrity verdict trên `hash(challenge + public key)`, nhờ đó verdict gắn chặt với khóa này.
- Lưu `keyId` do máy chủ trả về, làm mới token bằng `android/assert` (chỉ cần chữ ký, không tốn hạn mức), và tự động chứng thực lại khi gặp `unknown_key` hoặc `reattestation_required`.
- Tự động thử lại khi gặp lỗi tạm thời (mạng, 429, 5xx) với thời gian chờ tăng dần (backoff) ngắn.

## Emulator

Emulator không thể vượt qua cả hai luồng. Hãy cấp một [debug token](/app-check-lib/vi/guide/testing/#debug-token) cho các bản build debug:

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```
