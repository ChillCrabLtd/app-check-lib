---
title: "Ứng dụng iOS"
description: "Bật Apple App Attest và tích hợp client Swift tham khảo vào ứng dụng iOS của bạn."
---

Trên iOS, thư viện sử dụng **App Attest**. Repository cung cấp sẵn một client tham khảo là [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift): chỉ một file duy nhất, hỗ trợ iOS 15+, không phụ thuộc gì ngoài SDK. Bạn chỉ cần sao chép nó vào ứng dụng.

## 1. Bật App Attest

1. Trong cổng Apple Developer, mở App ID của bạn và bật capability **App Attest**.
2. Trong Xcode, thêm capability **App Attest** vào target của ứng dụng. Xcode sẽ tự thêm entitlement `com.apple.developer.devicecheck.appattest-environment`.
3. Ghi lại **Team ID** (tiền tố App ID gồm 10 ký tự) và **bundle ID** của bạn.

## 2. Cấu hình máy chủ

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // hoặc một mảng, ví dụ ứng dụng chính và các extension
}
```

| Tùy chọn | Mặc định | Khi nào cần thay đổi |
| --- | --- | --- |
| `allowDevelopment` | `false` | Đặt `true` trên máy chủ phát triển, cho các bản build chạy từ Xcode (môi trường development của App Attest) |
| `keyTtlSeconds` | 90 ngày | Khóa không được dùng trong khoảng thời gian này sẽ bị xóa; ứng dụng khi đó sẽ chứng thực khóa mới |
| `reattestAfterSeconds` | không đặt | Bắt buộc chứng thực lại định kỳ (ví dụ 180 ngày) |
| `allowedValidationCategories` | không đặt | Chỉ chấp nhận bản build App Store (4), TestFlight (2), development (3) hoặc ad hoc/enterprise (5) |
| `checkAttestation` | không đặt | Kiểm tra chính sách bổ sung trên khóa mới, chẳng hạn chỉ số gian lận (fraud metric) từ biên lai Apple |

## 3. Sử dụng client

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // đặt trước khi ký
request = try await appCheck.authorized(request) // thêm X-App-Check và X-App-Check-Proof
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` sẽ tự lấy token khi cần (chứng thực lần đầu, làm mới bằng assertion ở các lần sau) và ký chính xác request này. Hãy gán body và header `Authorization` **trước khi** gọi hàm này vì cả hai đều được ký.

### Xử lý mã 401

```swift
// errorCode(from:) là hàm của bạn: giải mã { "error": { "code": "…" } } từ body.
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // gọi authorized lại (tạo proof mới cho mỗi lần thử) và thử lại đúng một lần
}
```

`proof_invalid` có thể xảy ra khi đồng hồ thiết bị bị lệch đột ngột kể từ lần làm mới trước: lấy token mới sẽ đồng bộ lại đồng hồ. Chỉ thử lại **một lần**; nếu thất bại lần thứ hai thì đó là từ chối thật sự.

## Client làm giúp bạn những gì

```mermaid
flowchart TD
    A[authorized request] --> B{"Token còn hạn?"}
    B -- có --> S["Ký request bằng khóa"]
    B -- không --> C{"Đã đăng ký khóa?"}
    C -- có --> D["ios/assert: ký một challenge"]
    C -- không --> E["generateKey + attestKey với Apple"]
    E --> F[ios/attest]
    D -- unknown_key / reattestation_required --> E
    D --> S
    F --> S
```

- **Xử lý đồng thời (Concurrency):** nhiều request gửi đồng thời sẽ dùng chung một lượt làm mới token; một request không bao giờ bị ký bằng khóa không khớp với token của nó.
- **Mất phản hồi:** một khóa chỉ có thể chứng thực đúng một lần. Nếu phản hồi từ `ios/attest` bị thất lạc, client thử gửi lại với cùng bản chứng thực đó, rồi chuyển sang làm mới bằng khóa nếu cần.
- **Apple tạm gián đoạn:** khi gặp `DCError.serverUnavailable`, client giữ lại khóa hiện tại và thử lại sau thay vì tạo khóa mới (vốn tốn thêm một lượt gọi lên Apple).
- **Đồng hồ:** mốc thời gian trong proof dùng đồng hồ của máy chủ, suy ra từ `expiresAt - expiresIn` trong mỗi phản hồi cấp token.

## Simulator và CI

Simulator không thể dùng App Attest. Hãy cấp một [debug token](/app-check-lib/vi/guide/testing/#debug-token) cho các bản build debug:

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

Tuyệt đối không biên dịch debug token vào bản release.

## Các bản build và môi trường

| Bản build | Môi trường App Attest | Cấu hình máy chủ |
| --- | --- | --- |
| Chạy từ Xcode | development | `allowDevelopment: true` (chỉ máy chủ phát triển) |
| TestFlight | production | cấu hình production |
| App Store | production | cấu hình production |
| Simulator | không khả dụng | debug token |

Token tạo từ khóa development sẽ bị các máy chủ không bật `allowDevelopment` từ chối, ngay cả khi dùng chung chuỗi secret.

## Triển khai dần

Apple khuyến nghị đưa App Attest vào sử dụng từng bước, vì lượng khóa mới tăng đột biến có thể bị giới hạn tốc độ (throttle). Hãy bắt đầu ở [chế độ chỉ ghi log](/app-check-lib/vi/guide/production/#triển-khai-ở-chế-độ-chỉ-ghi-log): người dùng sẽ nhận khóa dần trong vài ngày mà chưa có ai bị chặn.
