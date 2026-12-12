---
title: "Phát triển và kiểm thử"
description: "Cấu hình máy chủ phát triển riêng, sử dụng debug token cho simulator, emulator và CI, cùng cách khắc phục các lỗi thường gặp."
---

Các bước kiểm tra trên production được thiết kế chặt chẽ có chủ đích: bản build chạy từ Xcode, file APK cài ngoài (sideload), simulator và emulator đều sẽ bị từ chối. Hãy chạy một **máy chủ phát triển riêng** với cấu hình nới lỏng, tuyệt đối không nới lỏng trên production.

## Bản build nào cần cấu hình gì

| Bản build | iOS | Android |
| --- | --- | --- |
| Simulator, emulator, CI | debug token | debug token |
| Chạy từ Xcode trên thiết bị thật | `ios.allowDevelopment: true` | không áp dụng |
| Bản debug trên thiết bị thật (Android Studio) | không áp dụng | SHA-256 của debug keystore trong `certificateSha256Digests`; nếu dùng Play Integrity, thêm `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Phản hồi thử nghiệm Play Console | không áp dụng | `playIntegrity.allowTestResponses: true` |
| TestFlight, Play internal testing | cấu hình production | cấu hình production (app signing key từ Play Console) |

Cấu hình máy chủ phát triển, giống như trong các ví dụ của dự án:

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // một chuỗi secret khác với production
  store,
  ios: { teamId, bundleId, allowDevelopment: development },
  android: {
    packageName,
    certificateSha256Digests: development ? [releaseDigest, debugKeystoreDigest] : [releaseDigest],
    playIntegrity: {
      responseKeys,
      hardwareKey: {},
      ...(development && { appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'], allowTestResponses: true }),
    },
  },
  debugTokens: development ? process.env.APP_CHECK_DEBUG_TOKENS?.split(',') : undefined,
  exposeErrorDetails: development, // trả kèm lý do cụ thể trong phản hồi lỗi
});
```

## Debug token

Debug token là một chuỗi bí mật (dài ít nhất 32 ký tự, một UUID là đủ) để bản build phát triển đổi lấy token mà không cần chứng thực. Bất kỳ ai có chuỗi này đều vào được hệ thống, vì vậy:

- **chỉ** đặt `debugTokens` trên máy chủ phát triển,
- cấp riêng cho từng lập trình viên hoặc từng tác vụ CI để có thể thu hồi lẻ khi cần,
- không đưa vào bản release (`#if DEBUG` trên iOS, `BuildConfig.DEBUG` trên Android).

```bash
uuidgen   # mỗi lập trình viên hoặc tác vụ CI một chuỗi riêng
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

Token đổi từ debug token mang cờ `debug: true` và không cần proof trên request. Một máy chủ **không cấu hình** `debugTokens` sẽ từ chối chúng ngay cả khi dùng chung secret, và trả về `404` trên route `debug`.

## Thử giao thức thủ công

Với debug token, bạn có thể gọi trực tiếp backend bằng `curl`:

```bash
# 1. Đổi debug token lấy app check token
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<một chuỗi trong debugTokens>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. Dùng token đó gọi API (debug token không cần proof)
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## Kiểm thử backend của bạn

Trong các bài test tự động, debug token là cách đơn giản nhất để có một caller hợp lệ. Cả `MemoryStore` lẫn dịch vụ (`now`) đều nhận hàm đồng hồ tùy chỉnh, giúp bạn kiểm thử trường hợp hết hạn mà không cần chờ đợi:

```ts
let clock = Date.now();
const appCheck = createAppCheck({
  secret: 'test-secret-test-secret-test-secret-0123',
  store: new MemoryStore(() => clock),
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  debugTokens: ['debug-token-debug-token-debug-token-0001'],
  now: () => clock,
});

const { token } = await appCheck.exchangeDebugToken({ debugToken: 'debug-token-debug-token-debug-token-0001', platform: 'ios' });
clock += 3601 * 1000; // token lúc này đã hết hạn
```

## Khắc phục sự cố

Hãy bật `exposeErrorDetails` trên máy chủ phát triển hoặc ghi log `event.reason` trong `onEvent`: trường `reason` chỉ rõ chính xác bước kiểm tra nào bị lỗi. Trang [mã lỗi](/app-check-lib/vi/reference/errors/) liệt kê ý nghĩa từng mã và hành động tương ứng của client.

| Triệu chứng | Nguyên nhân thường gặp |
| --- | --- |
| iOS `attestation_rejected`, "development-environment keys are not accepted" | Bản build chạy từ Xcode gọi tới máy chủ chưa bật `allowDevelopment` |
| iOS `attestation_rejected`, "attestation is for a different app" | Sai `teamId` hoặc `bundleId` |
| Android "app signing certificate is not accepted" | Dùng SHA-256 của upload key hoặc debug key thay vì app signing key |
| Android "app recognition verdict UNRECOGNIZED_VERSION is not accepted" | Bản build cài ngoài (sideload): thêm `'UNRECOGNIZED_VERSION'` trên máy chủ phát triển |
| Android "verdict is a Play Console test response" | Chỉ bật `allowTestResponses` trên máy chủ phát triển |
| Android "verified boot state is unverified" / "bootloader is unlocked" | Thiết bị thử nghiệm đã mở khóa bootloader: dùng máy đã khóa bootloader, hoặc dùng debug token |
| `proof_invalid`, "proof signature is invalid" | Host khác nhau (hãy đặt `proofHosts`), path hoặc query bị viết lại, hoặc `Authorization` thay đổi sau khi ký |
| `proof_invalid`, "request body does not match the signed digest" | Có lớp trung gian đã parse và serialize lại body trước khi kiểm tra |
| `proof_invalid`, "proof timestamp is outside the accepted window" | Đồng hồ thiết bị lệch quá xa và chưa làm mới token từ lúc đó; client sẽ tự đồng bộ lại khi làm mới |
| `misconfigured` lúc khởi động | Đọc thông báo lỗi: nó nêu rõ tên tùy chọn bị sai |
