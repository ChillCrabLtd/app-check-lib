---
title: "Đưa lên production"
description: "Triển khai chứng thực ứng dụng an toàn bằng chế độ chỉ ghi log, rà soát danh sách kiểm tra cho production và theo dõi các tín hiệu quan trọng."
---

Đưa chứng thực ứng dụng ra trước một API đang chạy là một quá trình triển khai theo từng bước, không phải bật tắt một công tắc: các phiên bản ứng dụng cũ chưa tích hợp client, những thiết bị không thể chứng thực và các sai sót cấu hình chỉ lộ diện khi có lưu lượng thực tế. Thư viện cung cấp sẵn **chế độ chỉ ghi log (log-only)** cho đúng mục đích này.

## Triển khai ở chế độ chỉ ghi log

```mermaid
flowchart LR
    A["1. Phát hành client<br/>trong phiên bản ứng dụng mới"] --> B["2. Máy chủ: enforce: false<br/>(chỉ ghi log)"]
    B --> C["3. Theo dõi onEvent<br/>phiên bản và thiết bị nào bị lỗi"]
    C --> D["4. Bật chặn trước trên<br/>các route nhạy cảm"]
    D --> E["5. enforce: true<br/>trên toàn hệ thống"]
```

Với `enforce: false`, request không đạt kiểm tra `check` hoặc `checkRequest` sẽ **không** bị từ chối: nó được báo qua `onEvent` (với `enforced: false`) và đi tiếp dưới dạng `{ verified: false }`, không có `caller`. Các route trao đổi thì không bao giờ bị nới lỏng: thiết bị chứng thực thất bại vẫn sẽ không nhận được token.

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller đáng tin cậy
} else {
  // cho đi qua như trước khi có app check, nhưng không cấp đặc quyền nào:
  // không thưởng, không dùng danh tính rate-limit từ token
}
```

Các route trao quyền lợi quan trọng vẫn có thể bắt buộc kiểm tra ngay cả khi phần còn lại đang ở chế độ chỉ ghi log:

```ts
await appCheck.check(input, { enforce: true }); // ném lỗi khi thất bại, bất kể cấu hình chung ra sao
```

Khi log cho thấy các phiên bản ứng dụng hiện tại đều vượt qua kiểm tra ổn định, hãy đặt `enforce: true` (giá trị mặc định) và yêu cầu người dùng cập nhật khỏi các phiên bản cũ chưa có client.

## Danh sách kiểm tra cho production

- [ ] `APP_CHECK_SECRET` là chuỗi ngẫu nhiên và khác nhau giữa môi trường phát triển và production.
- [ ] Không bật `allowDevelopment`, `debugTokens`, mã băm debug keystore, `UNRECOGNIZED_VERSION` hay `allowTestResponses` trên production.
- [ ] `certificateSha256Digests` chứa **app signing key** lấy từ Play Console.
- [ ] Nhiều instance dùng chung một store, và phương thức `add` mang tính nguyên tử (atomic).
- [ ] Đã đặt rate limit: theo IP trên `/app-check/*`, theo `caller.deviceId` trên các API.
- [ ] Bật `oneTimeProofs` (cần store dùng chung), hoặc dùng idempotency key cho các thao tác không có tính lũy đẳng (non-idempotent): nếu không, một request bị bắt có thể bị gửi lại trong khoảng `proofMaxAgeSeconds` (60 giây).
- [ ] `proofHosts` liệt kê các tên miền API công khai của bạn trên mọi dịch vụ có xác minh token.
- [ ] `onEvent` ghi log các lượt từ chối và cảnh báo khi có `warning`; `exposeErrorDetails` đã tắt.
- [ ] `enforce` được bật (mặc định) sau khi giai đoạn chỉ ghi log cho thấy các phiên bản hiện tại đều đạt.
- [ ] Android dùng Play Integrity: đã bật `hardwareKey` (phía client: `attestKey = true`).
- [ ] Android: số lượt chứng thực Play Integrity hằng ngày nằm trong hạn mức của ứng dụng. Với `googleApi`, đã đặt `maxDecodesPerMinute` để giới hạn lượt giải mã.
- [ ] Android key attestation: danh sách thu hồi luôn được cập nhật mới; có cảnh báo khi xuất hiện warning về danh sách bị cũ.

## Giám sát

Hãy theo dõi các tín hiệu sau trong log hoặc metric của bạn (tất cả đều đến từ `onEvent`):

| Tín hiệu | Ý nghĩa có thể xảy ra |
| --- | --- |
| `attestation_rejected` tăng đột biến trên một nền tảng | Thay đổi cấu hình, bản phát hành hệ điều hành mới, hoặc một cuộc tấn công: hãy đọc `reason` |
| Nhiều `unknown_key` / `reattestation_required` | Khóa hết hạn (`keyTtlSeconds`, `reattestAfterSeconds`) hoặc store bị mất dữ liệu |
| `provider_unavailable` | Không kết nối được tới Apple, Google hoặc danh sách thu hồi; client sẽ tự chờ và thử lại |
| `internal_error`, `misconfigured` | Lỗi chương trình hoặc lỗi cấu hình ở phía bạn |
| `warning` trên route trao đổi | Ví dụ: danh sách thu hồi Android không thể làm mới trong nhiều ngày |
| Nhiều request trên một `caller.deviceId` | Một thiết bị đang lạm dụng: rate limit theo thiết bị sẽ chặn lại |

## Thu hồi một thiết bị

Bản ghi khóa thiết bị được lưu dưới khóa chính là `deviceId` của nó. Xóa bản ghi này sẽ ngăn khóa đó làm mới token:

```ts
await store.delete(caller.deviceId); // ví dụ "ios:…" hoặc "android:…"
```

Các token đã cấp trước đó vẫn còn hiệu lực cho đến khi hết hạn (mặc định một giờ), và ứng dụng vẫn có thể chứng thực một khóa mới với `deviceId` mới. Để chặn hoàn toàn một đối tượng, hãy khóa **tài khoản** của họ thay vì chỉ chặn device ID.

## Các giá trị mặc định cần biết

| Tùy chọn | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | Thời hạn sống của token |
| `challengeTtlSeconds` | 300 | Thời hạn sống của challenge |
| `proofMaxAgeSeconds` | 60 | Độ lệch tối đa cho phép giữa timestamp của proof và đồng hồ máy chủ |
| `clockSkewSeconds` | 60 | Độ chênh lệch cho phép với timestamp của chứng chỉ và token |
| `oneTimeChallenges` | `true` khi có store | Mỗi challenge chỉ được chấp nhận một lần |
| `oneTimeProofs` | `false` | Từ chối việc gửi lại nguyên vẹn một request trong khung thời gian của proof |
| `ios.keyTtlSeconds` | 90 ngày | Khóa iOS không sử dụng sẽ bị xóa |
| `android.*.reattestAfterSeconds` | 30 ngày | Chu kỳ khóa Android phải chứng thực lại |
