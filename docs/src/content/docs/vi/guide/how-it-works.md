---
title: "Cách hoạt động"
description: "Cách Apple App Attest, Google Play Integrity và Android key attestation chứng minh các request đến từ ứng dụng di động chính chủ của bạn trên thiết bị thật."
---

Trang này giải thích, không đòi hỏi kiến thức nền về bảo mật, cách backend của bạn có thể phân biệt ứng dụng thật của mình với mọi nguồn khác gọi tới API. Nội dung bao gồm ba công nghệ nền tảng của thư viện — Apple App Attest, Google Play Integrity và Android key attestation — cùng cách thư viện biến chúng thành bước kiểm tra trên từng request API.

## Vấn đề

Ứng dụng di động của bạn giao tiếp với API qua internet. Và bất kỳ ai khác cũng có thể làm vậy:

- một script phát lại các request sao chép từ lưu lượng mạng của ứng dụng,
- một bản sao đã bị chỉnh sửa của ứng dụng, đóng gói lại kèm gian lận hoặc quảng cáo,
- một hệ thống bot chạy ứng dụng của bạn trên các trình giả lập (emulator),
- ai đó đã trích xuất API key từ file binary của ứng dụng.

Một API key hay một "bí mật" giấu trong ứng dụng không thể ngăn chặn bất kỳ tình huống nào kể trên. Mọi thứ đóng gói bên trong ứng dụng đều có thể bị trích xuất, và một khi đã trích xuất thì có thể bị dùng ở bất cứ đâu.

Điều bạn muốn là bản thân request phải tự chứng minh được: **"Tôi đến từ ứng dụng chính chủ, do bạn phát hành, đang chạy trên một thiết bị thật chưa bị chỉnh sửa."**

## Ý tưởng: để phần cứng điện thoại đứng ra bảo chứng

Điện thoại hiện đại có một con chip nhỏ, tách biệt — hoặc một vùng tách biệt trên chip chính — mà ngay cả hệ điều hành của chính chiếc điện thoại đó cũng không thể đọc được:

- **Secure Enclave** trên iPhone và iPad,
- **TEE** (Trusted Execution Environment) hoặc chip bảo mật **StrongBox** trên Android.

Nó có thể tạo ra một cặp khóa mật mã mà phần khóa bí mật (private key) không bao giờ rời khỏi con chip. Ứng dụng có thể yêu cầu chip ký dữ liệu, nhưng không ai có thể sao chép khóa đó ra ngoài, kể cả người có toàn quyền kiểm soát điện thoại.

Thành phần thứ hai là một bên thứ ba đáng tin cậy — Apple hoặc Google — đã kiểm tra con chip cùng ứng dụng và sẵn sàng xác nhận điều đó bằng một tuyên bố có chữ ký. Tuyên bố có chữ ký này gọi là **chứng thực (attestation)**.

:::tip[Một ví dụ tương tự]
Hãy nghĩ đến công chứng viên. Con chip trên điện thoại là một người có dấu vân tay không thể làm giả (khóa). Apple hoặc Google là công chứng viên kiểm tra giấy tờ tùy thân của người đó một lần và đóng dấu xác nhận: "dấu vân tay này thuộc về ứng dụng thật X trên một thiết bị chính hãng". Từ đó trở đi, một dấu vân tay mới trên mỗi bức thư (chữ ký trên mỗi request) là đủ để biết ai đã gửi nó.
:::

## Apple App Attest (iOS)

App Attest là một phần của framework DeviceCheck từ Apple.

```mermaid
sequenceDiagram
    autonumber
    participant App as Ứng dụng iOS của bạn
    participant SE as Secure Enclave
    participant Apple as Máy chủ Apple
    participant API as Backend của bạn
    App->>SE: Tạo khóa mới
    App->>API: Yêu cầu challenge
    API-->>App: challenge (ngẫu nhiên, hết hạn sau 5 phút)
    App->>Apple: Chứng thực khóa này với challenge này
    Apple->>SE: Kiểm tra thiết bị và ứng dụng
    Apple-->>App: Attestation: chuỗi chứng chỉ do Apple ký
    App->>API: keyId + challenge + attestation
    API->>API: Kiểm tra chữ ký Apple, app ID, challenge
    API-->>App: Token
```

**Những gì chứng thực của Apple chứng minh:**

- Khóa nằm trong Secure Enclave của một **thiết bị Apple chính hãng**.
- Khóa được tạo bởi **ứng dụng của bạn**: Apple ghi App ID của bạn (`<Team ID>.<bundle ID>`) vào trong chứng thực. Một ứng dụng bị ký lại hoặc chỉnh sửa sẽ có danh tính khác, hoặc không có chứng thực hợp lệ nào cả.
- Chứng thực là **mới tạo (fresh)**: nó chứa mã băm (hash) của challenge mà máy chủ bạn vừa cấp, nên chứng thực cũ không thể bị phát lại.

**Sau bước đó**, ứng dụng không cần quay lại gọi Apple nữa. Nó ký dữ liệu bằng chính khóa đó ("assertion"), và mỗi chữ ký đều mang theo một bộ đếm chỉ tăng tiến, nên chữ ký cũ không thể bị gửi lại.

Apple duy trì hai môi trường. Các bản build chạy từ Xcode chứng thực trong môi trường **development**, còn các bản App Store, TestFlight và ad hoc chứng thực trong môi trường **production**. Thư viện từ chối các khóa development trừ khi bạn cho phép (`ios.allowDevelopment`).

:::note[Những điều App Attest không thể làm]
Nó chứng minh đúng ứng dụng nào và đúng thiết bị nào. Nó không chứng minh ứng dụng đang chạy hoàn toàn nguyên vẹn ở thời điểm hiện tại: trên thiết bị đã jailbreak, kẻ tấn công vẫn có thể điều khiển ứng dụng chính chủ của bạn (ví dụ bằng công cụ hook) và buộc nó ký những gì họ muốn. Giới hạn tần suất (rate limit) theo thiết bị và kiểm tra trong nghiệp vụ vẫn là điều cần thiết.
:::

## Google Play Integrity (Android)

Play Integrity là một dịch vụ của Google Play. Ứng dụng yêu cầu Google Play trên thiết bị cấp một **kết quả đánh giá tính toàn vẹn (integrity verdict)**: một token được Google ký và mã hóa nhằm mô tả ứng dụng và thiết bị.

```mermaid
sequenceDiagram
    autonumber
    participant App as Ứng dụng Android của bạn
    participant KS as Android Keystore
    participant Play as Google Play
    participant API as Backend của bạn
    App->>API: Yêu cầu challenge
    API-->>App: challenge
    App->>KS: Tạo khóa thiết bị
    App->>Play: Yêu cầu verdict cho hash(challenge + khóa thiết bị)
    Play-->>App: Integrity token (được Google ký và mã hóa)
    App->>API: challenge + token + public key + chữ ký
    API->>API: Giải mã và kiểm tra verdict, hash và chữ ký
    API-->>App: Token + keyId
```

**Nội dung của verdict:**

| Trường verdict | Ý nghĩa | Chính sách mặc định |
| --- | --- | --- |
| `appRecognitionVerdict` | `PLAY_RECOGNIZED`: chính xác file binary do Google Play phân phối. `UNRECOGNIZED_VERSION`: đúng package và chứng chỉ của bạn, nhưng là bản build Play chưa từng thấy | Chỉ `PLAY_RECOGNIZED` |
| Chứng chỉ ký ứng dụng | SHA-256 của khóa dùng để ký ứng dụng | Phải là của bạn |
| `deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY`: thiết bị Android chính hãng đạt chứng nhận Play. `MEETS_STRONG_INTEGRITY`: cộng thêm tính toàn vẹn khởi động dựa trên phần cứng và bản vá bảo mật gần đây. `MEETS_BASIC_INTEGRITY`: có thể đã root hoặc mở khóa bootloader | `MEETS_DEVICE_INTEGRITY` |
| `appLicensingVerdict` | Được cài đặt hoặc mua từ Google Play | Không bắt buộc |
| Request hash hoặc nonce | Dữ liệu mà ứng dụng yêu cầu verdict gắn kèm | Phải khớp với challenge và khóa thiết bị này |

Thư viện gắn kết verdict với **cả** challenge của máy chủ và khóa thiết bị của ứng dụng: ứng dụng yêu cầu Play cấp verdict cho `hash(challenge + public key)`. Một verdict lấy từ điện thoại này không thể tái sử dụng cho một khóa nằm ở nơi khác.

**Hai cách giải mã token.** Google mã hóa các verdict. Máy chủ của bạn có thể tự giải mã các yêu cầu dạng *classic* bằng **response keys** tải về từ Play Console (không cần gọi sang Google). Cách khác là dùng API `decodeIntegrityToken` của Google để giải mã cả yêu cầu *classic* lẫn *standard*, thông qua một service account trên Google Cloud.

**Hạn mức (Quota).** Mỗi verdict tốn một lượt trong hạn mức Play Integrity hằng ngày của ứng dụng (mặc định 10.000 lượt). Đó là lý do thiết bị chỉ chứng thực một lần rồi sau đó làm mới token bằng khóa của chính nó, hoàn toàn miễn phí.

:::caution[Hãy bật hardwareKey]
Play Integrity bảo chứng cho ứng dụng và thiết bị, nhưng không bảo chứng nơi khóa của ứng dụng được lưu giữ. Khi bật `playIntegrity.hardwareKey`, ứng dụng còn gửi kèm chứng chỉ phần cứng của khóa (xem mục tiếp theo), giúp máy chủ biết chắc khóa không thể bị sao chép khỏi thiết bị. Nên bật tùy chọn này cho môi trường production.
:::

## Android key attestation

Các thiết bị Android có phần cứng bảo mật có thể tự chứng minh thông tin về một khóa bằng **chính phần cứng đó**, không cần Google Play và không cần gọi mạng. Tính năng này có từ Android 7; client Android tham khảo cũng nhắm cùng mức `minSdk 24`.

Khi ứng dụng tạo khóa trong Android Keystore với một *attestation challenge*, TEE hoặc StrongBox sẽ cấp một **chuỗi chứng chỉ (certificate chain)** cho khóa đó:

```mermaid
flowchart LR
    Root["Chứng chỉ gốc chứng thực<br/>phần cứng của Google"] --> Inter["CA trung gian<br/>(Google hoặc nhà sản xuất)"]
    Inter --> Attest["Khóa chứng thực thiết bị<br/>(nạp sẵn từ nhà máy hoặc RKP)"]
    Attest --> Leaf["Khóa ứng dụng của bạn<br/>+ mô tả khóa"]
```

Chứng chỉ lá (leaf certificate) mang theo phần **mô tả khóa (key description)** do phần cứng bảo mật ghi vào:

- **challenge** mà ứng dụng truyền vào (đảm bảo tính mới),
- **package name và mã băm chứng chỉ ký** của ứng dụng đã tạo ra khóa,
- **trạng thái verified boot**: bootloader có đang khóa không, và hệ điều hành có đúng là bản do nhà sản xuất ký không,
- **mức độ bảo mật**: TEE hay StrongBox (khóa bằng phần mềm sẽ bị từ chối),
- **mức bản vá (patch level)** của hệ điều hành.

Máy chủ kiểm tra chuỗi chứng chỉ ngược lên các chứng chỉ gốc (root certificate) do Google công bố. Cơ chế này hoạt động ngoại tuyến và không có hạn mức. Nó cũng chạy được trên thiết bị không có Google Play, nên là lựa chọn phù hợp cho ứng dụng phân phối ngoài Play Store.

:::caution[Keybox bị rò rỉ]
Các thiết bị cũ được nạp khóa chứng thực ngay từ nhà máy ("keybox"), và một số khóa này đã bị rò rỉ. Cho đến khi Google thu hồi một khóa bị rò rỉ, người nắm giữ nó có thể giả mạo chứng thực. Thư viện sẽ kiểm tra danh sách thu hồi của Google. Để có mức đảm bảo mạnh nhất, `requireRemoteProvisioning` chỉ chấp nhận các khóa cấp qua Remote Key Provisioning — do Google cấp ngắn hạn và có thể thu hồi theo từng thiết bị. Khi bật tùy chọn này, các thiết bị cũ không hỗ trợ sẽ bị từ chối.
:::

## Nên chọn cơ chế nào

| | App Attest | Play Integrity | Key attestation |
| --- | --- | --- | --- |
| Nền tảng | iOS 14+ (client mẫu nhắm iOS 15+) | Android có Google Play | Android, có hoặc không có Google Play |
| Bên bảo chứng | Apple | Google Play | Phần cứng bảo mật của thiết bị, được Google chứng nhận |
| Chứng minh ứng dụng | Team ID + bundle ID | Package + chứng chỉ ký + đúng file binary từ Play | Package + chứng chỉ ký |
| Chứng minh thiết bị | Thiết bị Apple chính hãng | Thiết bị đạt chứng nhận Play, chưa chỉnh sửa | Bootloader đã khóa, hệ điều hành đã xác thực |
| Gọi mạng mỗi lần chứng thực | Apple | Google Play (và API của Google nếu dùng `googleApi`) | Không |
| Hạn mức (Quota) | Không có hạn mức theo ứng dụng, nhưng Apple có thể giới hạn khi tạo đột biến nhiều khóa mới: hãy triển khai dần | Hạn mức theo ngày (mặc định 10.000) | Không |
| Cấu hình | `ios` | `android.playIntegrity` | `android.keyAttestation` |

Trên Android, bạn chỉ cấu hình **đúng một** trong hai luồng. Nếu chấp nhận cả hai cùng lúc, kẻ tấn công chỉ việc chọn luồng dễ vượt qua hơn.

## Thư viện bổ sung điều gì: chứng thực một lần, kiểm tra nhẹ nhàng về sau

Gọi lên Apple hoặc Google trên mỗi request sẽ rất chậm và nhanh chóng cạn hạn mức. Thư viện chứng thực thiết bị **một lần**, sau đó cấp cho nó một **token** ngắn hạn, và yêu cầu một **chữ ký** trên từng request.

### Bước 1: chứng thực một lần

Ứng dụng lấy một challenge từ máy chủ của bạn và chứng thực khóa mới tạo như các sơ đồ ở trên. Máy chủ lưu khóa công khai (public key) của thiết bị (một **bản ghi khóa — key record**) và trả về một **token**: một JWT có chữ ký, mặc định có hiệu lực trong một giờ.

### Bước 2: làm mới bằng chữ ký

Khi token hết hạn, ứng dụng không cần chứng thực lại. Nó ký một challenge mới bằng khóa của mình (`ios/assert` hoặc `android/assert`) để nhận token mới. Việc này không cần gọi Apple hay Google. Sau vài tuần (`reattestAfterSeconds`), hoặc bất cứ khi nào chính sách của bạn thay đổi, máy chủ sẽ yêu cầu chứng thực đầy đủ lại từ đầu.

### Bước 3: mọi request API đều được ký

Nếu chỉ có token thì nó sẽ giống một bearer secret: chỉ cần sao chép ra là dùng được ở nơi khác. Vì vậy, mỗi request còn mang theo một **proof**: chữ ký của khóa thiết bị trên chính nội dung request đó.

```mermaid
sequenceDiagram
    participant App as Ứng dụng của bạn
    participant API as Backend của bạn
    App->>App: Ký host, method, path, thời gian, nonce,<br/>hash body và header Authorization
    App->>API: Request + X-App-Check (token) + X-App-Check-Proof
    API->>API: 1. Kiểm tra chữ ký token (không cần truy vấn lưu trữ)
    API->>API: 2. Kiểm tra proof với khóa nằm trong token
    API->>API: 3. So sánh body với mã băm đã ký
    API-->>App: Phản hồi từ API của bạn
```

Bản thân token đã chứa khóa công khai của thiết bị, nên việc kiểm tra proof không cần tra cứu cơ sở dữ liệu. Một request bị bắt trên mạng không thể bị sửa đổi (đổi path, body hay tài khoản) mà không làm hỏng chữ ký, và nó hết hạn sau khoảng một phút. `oneTimeProofs` thậm chí còn từ chối cả việc gửi lại nguyên vẹn request đó trong khoảng một phút này.

```mermaid
stateDiagram-v2
    [*] --> NoKey
    NoKey --> Registered: chứng thực (Apple / Google / phần cứng)
    Registered --> HasToken: cấp token
    HasToken --> HasToken: các request API, mỗi request đều được ký
    HasToken --> Registered: token hết hạn, làm mới bằng chữ ký
    Registered --> NoKey: unknown_key hoặc reattestation_required
```

## Những mối đe dọa được ngăn chặn

| Mối đe dọa | Có chặn không? | Cách ngăn chặn |
| --- | --- | --- |
| Script và bot gọi trực tiếp API của bạn | Có | Không có chứng thực, không có token |
| Ứng dụng bị chỉnh sửa hoặc đóng gói lại | Có | Danh tính ký ứng dụng không phải của bạn |
| Trình giả lập (emulator, simulator), bot farm trên thiết bị ảo | Có | Không thể chứng thực (dùng debug token để tự kiểm thử) |
| Phát lại một lần chứng thực hoặc làm mới token | Có | Challenge có chữ ký, có thời hạn và chỉ dùng một lần |
| Token bị sao chép khỏi thiết bị | Có | Request phải được ký bởi khóa phần cứng |
| Request bị bắt trên mạng rồi gửi lại hoặc sửa đổi | Có | Chữ ký bao phủ toàn bộ request; bật `oneTimeProofs` để chặn gửi lại nguyên vẹn |
| Ứng dụng chính chủ bị điều khiển bởi công cụ hook trên thiết bị jailbreak/root | Một phần | Chứng thực chỉ chứng minh ứng dụng và thiết bị, không đảm bảo tính toàn vẹn lúc chạy. Hãy giới hạn theo `caller.deviceId` và kiểm tra quy tắc nghiệp vụ |
| Thiết bị Android có keybox bị rò rỉ nhưng chưa bị thu hồi | Một phần | Danh sách thu hồi; bật `requireRemoteProvisioning` hoặc `MEETS_STRONG_INTEGRITY` để bịt kín |
| Play Integrity không bật `hardwareKey`, khóa bị trích xuất sau một lần verdict hợp lệ | Không | Bật `hardwareKey` |

Chứng thực ứng dụng làm tăng chi phí tấn công lên rất nhiều. Tuy nhiên, nó không thay thế cho xác thực người dùng (authentication), phân quyền (authorization) và giới hạn tần suất (rate limit): hãy giữ nguyên các cơ chế đó và sử dụng `caller.deviceId` như một tín hiệu bổ sung.

## Thuật ngữ

| Thuật ngữ | Ý nghĩa |
| --- | --- |
| Challenge | Một giá trị ngẫu nhiên từ máy chủ của bạn, có hiệu lực 5 phút, chỉ dùng một lần. Chứng minh bản chứng thực hoặc chữ ký là mới tạo. |
| Attestation (Chứng thực) | Tuyên bố có chữ ký của Apple, Google hoặc phần cứng thiết bị xác nhận về một khóa, một ứng dụng và một thiết bị. |
| Device key (Khóa thiết bị) | Khóa P-256 được tạo trong phần cứng bảo mật của thiết bị. Phần khóa bí mật không bao giờ rời khỏi thiết bị. |
| Key record (Bản ghi khóa) | Dữ liệu máy chủ lưu cho mỗi khóa thiết bị: khóa công khai và những thông tin chứng thực đã xác lập. |
| Token | JWT ngắn hạn do máy chủ cấp sau khi chứng thực hoặc làm mới. Được gửi trong header `X-App-Check`. |
| Proof | Chữ ký do khóa thiết bị tạo ra trên một request API cụ thể. Được gửi trong header `X-App-Check-Proof`. |
| Debug token | Chuỗi bí mật để các bản build phát triển trên simulator và emulator đổi lấy token. Không bao giờ dùng trong production. |
