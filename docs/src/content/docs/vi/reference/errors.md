---
title: "Mã lỗi"
description: "Tài liệu tra cứu toàn bộ mã AppCheckError, mã trạng thái HTTP và hành động mong đợi từ client."
---

Mọi lỗi đều là một `AppCheckError` gồm mã `code`, mã trạng thái HTTP `status` cố định, thông điệp chung `publicMessage` an toàn để gửi ra ngoài và thông điệp chi tiết `message` dành cho log của bạn. `appCheck.errorResult(error)` chuyển mọi lỗi thành một phản hồi:

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

Các mã 4xx dành cho client xử lý. Các mã 5xx chỉ ra vấn đề ở phía máy chủ: cấu hình sai, lỗi chương trình hoặc nhà cung cấp không phản hồi.

## Các route trao đổi (`/app-check/*`)

| Mã lỗi | Status | Ý nghĩa | Client nên làm gì |
| --- | --- | --- | --- |
| `invalid_request` | 400 | Thiếu trường, sai định dạng hoặc vượt quá kích thước | Sửa lại client; không thử lại nguyên trạng |
| `payload_too_large` | 413 | Body vượt quá giới hạn | Sửa lại client |
| `invalid_challenge` | 400 | Challenge đã hết hạn, đã được dùng hoặc không do máy chủ này cấp | Lấy challenge mới và thử lại |
| `attestation_rejected` | 403 | Chứng thực không đạt một kiểm tra (ứng dụng, thiết bị, môi trường, chính sách) | Không lặp lại vô hạn; xem lý do trong log máy chủ |
| `assertion_rejected` | 403 | Chữ ký làm mới không hợp lệ (sai khóa hoặc phát lại assertion iOS) | Thường là lỗi ở client; nếu tiếp diễn, hãy chứng thực khóa mới |
| `unknown_key` | 401 | Máy chủ không biết khóa này (hết hạn, đã xóa hoặc chưa từng đăng ký) | Bỏ khóa cũ, chứng thực khóa mới |
| `reattestation_required` | 401 | Khóa đã đến hạn chứng thực lại, hoặc chính sách đã thay đổi | Bỏ khóa cũ, chứng thực khóa mới |
| `provider_unavailable` | 503 | Không kết nối được API của Google hoặc danh sách thu hồi Android | Chờ tăng dần (back off), tôn trọng `Retry-After` |
| `platform_not_configured` | 404 | Máy chủ chưa cấu hình `ios`, hoặc chưa cấu hình `android`, hoặc không bật luồng Android này | Sửa cấu hình máy chủ hoặc client |
| `not_found` | 404 | Route không tồn tại, hoặc gọi `debug` trên máy chủ không cấu hình debug token | Kiểm tra lại URL |
| `method_not_allowed` | 405 | Không phải phương thức `POST` | Dùng `POST` |

## Các request API (`check`, `checkRequest`)

| Mã lỗi | Status | Ý nghĩa | Client nên làm gì |
| --- | --- | --- | --- |
| `token_missing` | 401 | Không có header `X-App-Check` | Lấy token |
| `token_invalid` | 401 | Chữ ký sai, issuer sai, hoặc token debug/development không được chấp nhận ở đây | Bỏ token, làm mới và thử lại một lần |
| `token_expired` | 401 | Token đã hết hạn | Làm mới token và thử lại một lần |
| `proof_missing` | 401 | Không có header `X-App-Check-Proof` | Ký request |
| `proof_invalid` | 401 | Chữ ký sai, sai host, body không khớp, timestamp nằm ngoài khung cho phép hoặc nonce bị dùng lại | Làm mới token (để đồng bộ lại đồng hồ), ký lại và thử lại một lần |
| `payload_too_large` | 413 | Body vượt quá `maxBodyBytes` khi kiểm tra proof | Dùng `verifyBody: false` trên các route upload |

## Mã lỗi phía máy chủ

| Mã lỗi | Status | Ý nghĩa |
| --- | --- | --- |
| `misconfigured` | 500 | Được ném từ `createAppCheck` lúc khởi động khi cấu hình sai, hoặc lúc chạy khi gọi sai API (ví dụ gọi `check` mà thiếu `body`) |
| `internal_error` | 500 | Lỗi ngoài dự kiến, chẳng hạn store ngừng hoạt động. Lỗi gốc nằm trong trường `error` của `onEvent` |

## Xem lý do chi tiết

Trường `message` trong phản hồi cố tình được giữ chung chung: lý do quá chi tiết sẽ giúp kẻ tấn công điều chỉnh cách thử nghiệm. Để xem lý do cụ thể:

- ghi log `event.reason` trong `onEvent` (luôn có sẵn), hoặc
- đặt `exposeErrorDetails: true` trên máy chủ **phát triển** để đưa lý do vào thẳng phản hồi.
