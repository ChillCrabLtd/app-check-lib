---
title: "Khóa, chứng chỉ và chuỗi tin cậy"
description: "Cách khóa công khai/khóa bí mật hoạt động, chứng chỉ gốc của Apple và Google là gì, chuỗi chứng chỉ được xác minh ra sao và vì sao kẻ tấn công không thể giả mạo bản chứng thực hay proof."
---

Chứng thực ứng dụng dựa trên hai ý tưởng đơn giản của mật mã học khóa công khai: **cặp khóa bất đối xứng** (một khóa để ký và một khóa tương ứng để xác minh) cùng **chuỗi chứng chỉ (certificate chain)** bắt nguồn từ **chứng chỉ gốc (root certificate) của Apple và Google**. Trang này giải thích cách hai yếu tố đó kết hợp với nhau và vì sao mọi nỗ lực giả mạo phổ biến đều thất bại.

## Khóa bí mật và khóa công khai

Khác với mật khẩu hay API key — nơi cả hai bên dùng chung cùng một bí mật — mật mã học bất đối xứng tạo ra một **cặp khóa** liên kết với nhau về mặt toán học (thư viện này dùng **ECDSA trên đường cong P-256**):

- **Khóa bí mật (private key):** được giữ kín trên thiết bị. Nó dùng để tạo **chữ ký số** cho bất kỳ thông điệp nào.
- **Khóa công khai (public key):** được chia sẻ thoải mái với máy chủ của bạn. Bất kỳ ai giữ khóa này đều có thể **xác minh** rằng chữ ký được tạo bởi khóa bí mật tương ứng cho chính xác thông điệp đó.

```mermaid
flowchart LR
    Msg["Thông điệp<br/>(challenge hoặc request HTTP)"] --> Sign["Ký bằng Khóa bí mật<br/>(bên trong phần cứng điện thoại)"]
    Sign --> Sig["Chữ ký số"]
    Msg --> Verify["Xác minh bằng Khóa công khai<br/>(trên backend của bạn)"]
    Sig --> Verify
    Verify --> Res["Chỉ hợp lệ khi cả khóa<br/>và từng byte đều khớp"]
```

Ba tính chất giúp cơ chế này vận hành vững chắc:

1. **Quan hệ một chiều:** tính khóa công khai từ khóa bí mật diễn ra tức thì, nhưng tính ngược khóa bí mật từ khóa công khai — hoặc từ hàng triệu chữ ký — là bất khả thi về mặt toán học.
2. **Ràng buộc theo thông điệp:** thay đổi dù chỉ một byte duy nhất của thông điệp (ví dụ đổi `/orders/1` thành `/orders/2`, hoặc chỉnh sửa phần JSON body) sẽ khiến bước xác minh thất bại ngay lập tức.
3. **Không có bí mật dùng chung trên máy chủ:** backend của bạn chỉ bao giờ lưu **khóa công khai** của thiết bị. Ngay cả khi ai đó đọc được toàn bộ cơ sở dữ liệu của bạn, họ vẫn không thể ký request mạo danh thiết bị đó.

### Vì sao khóa bí mật phải nằm trong phần cứng

Nếu ứng dụng tạo một khóa bí mật thông thường bằng phần mềm (lưu trong tùy chọn ứng dụng hoặc bộ nhớ), kẻ tấn công trên điện thoại đã root hoặc trình giả lập có thể trích xuất file khóa đó rồi đem chạy từ một máy chủ bot.

Thay vào đó, iOS (**Secure Enclave**) và Android (**TEE** hoặc **StrongBox**) tạo khóa bí mật *bên trong một con chip phần cứng tách biệt*. Con chip chỉ mở duy nhất một thao tác cho ứng dụng: *"đây là một mã băm, hãy ký nó."* Không hề có lệnh nào để đọc hay xuất các byte của khóa bí mật ra khỏi chip.

## Chứng chỉ là gì?

Một mình khóa công khai chỉ chứng minh *"ai ký thông điệp này thì đang giữ khóa bí mật tương ứng."* Nó **không** chứng minh *ai* đã tạo ra khóa đó — kẻ tấn công trên một chiếc máy tính xách tay có thể tạo một cặp khóa P-256 chỉ trong một mili giây.

Một **chứng chỉ (certificate)** giải quyết vấn đề đó. Nó là một tài liệu có cấu trúc chứa:

1. Một **khóa công khai** (khóa của chủ thể),
2. Các **tuyên bố (claim)** về khóa đó (ứng dụng nào đã tạo nó, con chip có phải phần cứng chính hãng không, bootloader có đang khóa không, mã băm của challenge), và
3. Một **chữ ký** bao phủ toàn bộ các trường đó, được tạo bằng **khóa bí mật của bên cấp phát (issuer)** đáng tin cậy.

Vì chữ ký bao phủ cả khóa công khai lẫn các tuyên bố, không ai có thể chỉnh sửa một tuyên bố nào (chẳng hạn thay đổi package name hoặc challenge) mà không làm vô hiệu hóa chữ ký của bên cấp phát.

## Chứng chỉ gốc của Apple và Google

Làm sao backend của bạn biết mình có thể tin tưởng bên cấp phát đã ký chứng chỉ đó? Bằng cách lần theo một **chuỗi chứng chỉ (certificate chain)** đi ngược lên tới một **chứng chỉ gốc (root certificate)** mà backend của bạn đã tin tưởng sẵn từ trước khi bất kỳ request nào tới.

- **Apple App Attest Root CA:** chứng chỉ gốc cấp cao nhất của Apple dành cho App Attest.
- **Google Hardware Attestation Root CAs:** các chứng chỉ gốc do Google công bố dành cho Android Key Attestation (cùng các khóa ký/mã hóa của Google cho Play Integrity).

Những chứng chỉ gốc này được **ghim sẵn (hardcode) bên trong `@chillcrab/app-check`**. Backend của bạn không bao giờ tin vào một chứng chỉ gốc do client gửi lên — nếu client đính kèm một chứng chỉ gốc trong chuỗi, thư viện sẽ loại bỏ nó và chỉ kiểm tra đối chiếu với các chứng chỉ gốc của Apple hoặc Google đã ghim sẵn.

```mermaid
flowchart TB
    Root["Root CA đã ghim sẵn<br/>(Apple hoặc Google, hardcode trong thư viện)"]
    Inter["Chứng chỉ CA trung gian<br/>(do Root CA ký)"]
    Attest["Chứng chỉ chứng thực thiết bị / lô sản xuất<br/>(do CA trung gian ký)"]
    Leaf["Chứng chỉ lá: Khóa ứng dụng của bạn<br/>+ App ID, trạng thái Boot, Challenge<br/>(do Khóa chứng thực thiết bị ký)"]

    Root -- "xác minh chữ ký của" --> Inter
    Inter -- "xác minh chữ ký của" --> Attest
    Attest -- "xác minh chữ ký của" --> Leaf
```

Khi máy chủ của bạn nhận được một bản chứng thực, nó sẽ kiểm tra tuần tự từng mắt xích:

1. **Khóa công khai của Root CA đã ghim** có xác minh được chữ ký trên **CA trung gian** không?
2. **Khóa công khai của CA trung gian** có xác minh được chứng chỉ kế tiếp, kéo dài xuống tận **chứng chỉ lá (Leaf certificate)** không?
3. Tất cả các chứng chỉ có nằm trong thời hạn hiệu lực, và không chứng chỉ nào nằm trong **danh sách thu hồi (revocation list)** của Google (trên Android) không?
4. Các tuyên bố bên trong chứng chỉ lá có khớp với ứng dụng của **bạn** (`teamId` + `bundleId` trên iOS; `packageName` + `certificateSha256Digests` trên Android), một thiết bị đã khóa/được xác thực, và **chính xác challenge mới** mà máy chủ của bạn vừa cấp không?

Nếu mọi bước đều vượt qua, backend của bạn lúc này đã có bằng chứng mật mã — được Apple hoặc Google bảo chứng — rằng chính xác khóa công khai này đang nằm bên trong phần cứng chính hãng chạy ứng dụng chính chủ của bạn.

:::note[Còn Play Integrity thì sao?]
Play Integrity dùng cùng ý tưởng khóa công khai nhưng trong một lớp vỏ khác: Google Play ký (và mã hóa) một kết quả đánh giá dạng JSON (verdict) bằng khóa của Google. Máy chủ của bạn xác minh chữ ký của Google ngay tại chỗ bằng `responseKeys` (hoặc thông qua API `decodeIntegrityToken` của Google) và kiểm tra `requestHash` của verdict khớp với `hash(challenge + khóa công khai thiết bị)`. Bật thêm `hardwareKey` sẽ bổ sung cả chuỗi chứng chỉ phần cứng ở trên.
:::

## Cách kẻ tấn công thử giả mạo — và vì sao mọi cách đều thất bại

| Hình thức tấn công | Kẻ tấn công cố làm gì | Vì sao thất bại |
| --- | --- | --- |
| **Giả mạo chữ ký** | Đoán hoặc tạo chữ ký giả cho khóa công khai của một thiết bị thật mà không có khóa bí mật | Phá vỡ ECDSA P-256 đòi hỏi giải bài toán logarit rời rạc trên đường cong elliptic, vốn bất khả thi về mặt tính toán. |
| **Tạo chuỗi chứng chỉ giả** | Tự tạo Root CA riêng, phát hành chứng chỉ lá khai báo app ID cùng challenge của bạn rồi gửi lên | Thư viện bỏ qua các root do client gửi lên và xác minh chuỗi nghiêm ngặt theo các **Apple / Google Root CA đã ghim**. Root tự tạo bị từ chối với mã `attestation_rejected`. |
| **Chỉnh sửa chứng chỉ thật** | Lấy một chứng chỉ hợp lệ từ ứng dụng khác hoặc từ một challenge cũ rồi sửa app ID hoặc challenge bên trong | Sửa bất kỳ byte nào cũng làm hỏng chữ ký của CA cấp trên đối với chứng chỉ lá. Quá trình xác minh thất bại ngay lập tức. |
| **Phát lại bản chứng thực thật** | Bắt payload `ios/attest` hoặc `android/*` của một điện thoại chính hãng rồi gửi lại lần nữa | Mọi bản chứng thực đều phải gắn với một `challenge` ngẫu nhiên do máy chủ ký, hết hạn sau 5 phút và được đánh dấu đã dùng nguyên tử (atomic) ngay lần đầu (`invalid_challenge`). |
| **Đánh cắp token `X-App-Check` hợp lệ** | Trích xuất JWT từ lưu lượng mạng hoặc bộ nhớ rồi gọi API của bạn từ một script | Token chứa `publicKey` của thiết bị. Mọi request API đều yêu cầu thêm `X-App-Check-Proof`, được ký bởi khóa bí mật phần cứng tương ứng. Không có con chip của điện thoại, token không thể dùng được (`proof_invalid`). |
| **Sửa đổi hoặc phát lại request API đã ký** | Chặn một request hợp lệ rồi sửa path, JSON body hoặc user token `Authorization`, hay gửi lại nguyên vẹn | `X-App-Check-Proof` ký trên host, method, path+query, timestamp, nonce, SHA-256 của body gốc và SHA-256 của `Authorization`. Mọi thay đổi đều làm hỏng chữ ký; proof hết hạn sau 60 giây và `oneTimeProofs` chặn việc gửi lại nguyên bản. |
| **Dùng keybox nhà máy Android bị rò rỉ** | Nạp khóa chứng thực của nhà sản xuất bị rò rỉ lên thiết bị đã root để tự phát hành chứng chỉ phần cứng | Thư viện tự động kiểm tra **danh sách thu hồi** của Google. Để bảo vệ mạnh nhất, hãy bật `requireRemoteProvisioning` (key attestation) hoặc `MEETS_STRONG_INTEGRITY` (Play Integrity), chỉ chấp nhận các khóa ngắn hạn cấp phát từ xa cho từng thiết bị. |

## Ghép tất cả thành một luồng hoàn chỉnh

```mermaid
sequenceDiagram
    autonumber
    participant Device as Phần cứng điện thoại (Khóa bí mật)
    participant CA as Apple / Google (Root CA)
    participant Server as Backend của bạn (Root CA đã ghim)

    Server-->>Device: 1. Challenge mới, dùng một lần
    Device->>CA: 2. Phần cứng chứng minh khóa + ứng dụng + challenge
    CA-->>Device: 3. Chuỗi chứng chỉ đã ký
    Device->>Server: 4. Chuỗi chứng chỉ + challenge
    Server->>Server: 5. Xác minh chuỗi lên tới Root CA đã ghim<br/>Lưu Khóa công khai thiết bị, cấp token JWT
    Server-->>Device: 6. Token ngắn hạn (nhúng sẵn Khóa công khai)
    Device->>Server: 7. Request API + token + chữ ký Khóa bí mật
    Server->>Server: 8. Xác minh token & kiểm tra chữ ký bằng Khóa công khai<br/>(không truy vấn DB, không gọi Apple/Google)
```

Muốn xem cùng quy trình này dưới dạng một câu chuyện trực quan ngắn gọn không dùng thuật ngữ mật mã? Hãy đọc [Một câu chuyện thực tế](/app-check-lib/vi/guide/story/).
