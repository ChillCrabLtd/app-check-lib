---
title: "Bắt đầu nhanh"
description: "Khởi chạy backend @chillcrab/app-check hoạt động được chỉ trong vài phút và nắm tổng quan mô hình tích hợp đầy đủ."
---

Trang này giúp bạn chạy một backend hoàn chỉnh chỉ trong vài phút và hình dung tổng thể quá trình tích hợp. Các trang tiếp theo sẽ đi sâu vào từng phần.

## Những gì bạn cần

- **Node.js 26.14.0 trở lên**, hoặc **Cloudflare Workers**. Thư viện không có dependency lúc runtime.
- Với iOS: một tài khoản Apple Developer và capability **App Attest** được bật trên App ID của bạn.
- Với Android: **package name** của ứng dụng và mã SHA-256 của **app signing key** (Play Console → Test and release → App integrity → App signing). Nếu dùng Play Integrity, cần bật API này trong Play Console.

## Cài đặt

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // hoặc require(...)
```

## Tổng quan mô hình tích hợp

```mermaid
flowchart TB
    subgraph App["Ứng dụng của bạn (iOS / Android)"]
        Client["AppCheckClient<br/>(client tham khảo, sao chép vào ứng dụng)"]
    end
    subgraph Backend["Backend của bạn"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["Middleware trên các route API<br/>appCheck.check / checkRequest"]
        API["Các handler API của bạn<br/>(caller.deviceId, caller.platform)"]
        Store[("Store<br/>khóa thiết bị, challenge đã dùng")]
    end
    Client -- "challenge, chứng thực, làm mới" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

Có bốn mảnh ghép cần thiết lập:

1. **Cấu hình** dịch vụ một lần với `createAppCheck(...)`: chuỗi secret, store, cùng các mục `ios` và `android`. [Backend →](/app-check-lib/vi/guide/backend/)
2. **Gắn các route trao đổi** dưới `/app-check/`: nơi ứng dụng lấy challenge và token. Chỉ một lệnh gọi xử lý toàn bộ các route này.
3. **Kiểm tra mọi request API** trong middleware, trước khi handler của bạn chạy. Khi thành công, bạn nhận được `caller` đã xác minh.
4. **Thêm client** vào ứng dụng. Repository có sẵn client tham khảo cho [iOS](/app-check-lib/vi/guide/ios/) (Swift) và [Android](/app-check-lib/vi/guide/android/) (Kotlin) để bạn sao chép vào dự án.

## Backend tối giản

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // ngẫu nhiên, tối thiểu 32 ký tự
  store: new MemoryStore(), // chỉ dùng cho một tiến trình; xem "Backend" để dùng Redis hoặc SQL
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // app signing key, lấy từ Play Console
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // khuyến nghị: khóa thiết bị phải nằm trong phần cứng bảo mật
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // Đọc toàn bộ body không giới hạn để ví dụ gọn ngắn: ví dụ backend đầy đủ có giới hạn kích thước
    // và chỉ đọc body sau khi chữ ký proof đã hợp lệ.
    const body = Buffer.concat(await req.toArray());

    // 1. Các route trao đổi: challenge, ios/attest, ios/assert, android/..., debug.
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. Các route còn lại: bắt buộc phải có token hợp lệ và proof của request.
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // chỉ xảy ra ở chế độ chỉ ghi log; xem "Đưa lên production"
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // 4xx/5xx với { error: { code, message } }
  }
}).listen(3000);

function parseJson(body: Buffer): unknown {
  try {
    return body.length === 0 ? {} : JSON.parse(body.toString('utf8'));
  } catch {
    throw new AppCheckError('invalid_request', 'body is not valid JSON');
  }
}

function send(res: ServerResponse, result: AppCheckHttpResult): void {
  res.writeHead(result.status, { 'content-type': 'application/json', ...result.headers });
  res.end(JSON.stringify(result.body));
}
```

[Ví dụ backend](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend) là phiên bản sẵn sàng cho production của file này, và trang [Backend](/app-check-lib/vi/guide/backend/) trình bày cách dùng với Express, Hono và Cloudflare Workers.

## Chạy backend mẫu

Repository đi kèm một backend hoàn chỉnh bạn có thể chạy ngay trên máy:

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && bun install
cp examples/backend/.env.example examples/backend/.env   # sau đó điền thông tin cấu hình
bun run example:backend
```

Backend này phục vụ các route trao đổi dưới `/app-check/` và một API nhỏ được bảo vệ dưới `/api/`. Hãy trỏ client iOS hoặc Android tham khảo vào đó, hoặc dùng một [debug token](/app-check-lib/vi/guide/testing/#debug-token) từ simulator.

## Bước tiếp theo

| Bạn muốn… | Đọc thêm |
| --- | --- |
| Hiểu rõ từng thành phần trước | [Cách hoạt động](/app-check-lib/vi/guide/how-it-works/) |
| Thiết lập máy chủ bài bản (store, framework, nhiều instance) | [Backend](/app-check-lib/vi/guide/backend/) |
| Tích hợp App Attest vào ứng dụng iOS | [Ứng dụng iOS](/app-check-lib/vi/guide/ios/) |
| Chọn và thiết lập Play Integrity hoặc key attestation | [Ứng dụng Android](/app-check-lib/vi/guide/android/) |
| Kiểm thử trên simulator, emulator và bản debug | [Phát triển và kiểm thử](/app-check-lib/vi/guide/testing/) |
| Triển khai mà không làm hỏng phiên bản ứng dụng cũ | [Đưa lên production](/app-check-lib/vi/guide/production/) |
| Viết client bằng ngôn ngữ khác (Flutter, React Native…) | [Giao thức HTTP](/app-check-lib/vi/reference/http-api/) |
| Để AI coding agent tự thực hiện tích hợp | [Skill cho AI agent](/app-check-lib/vi/guide/ai-agents/) |
