---
title: 快速开始
description: "在几分钟内启动一个可运行的 @chillcrab/app-check 后端，并了解完整集成的整体结构。"
---

本页将帮助你在几分钟内跑通一个后端示例，并展示完整集成的整体架构。后续页面会逐一详细展开各个部分。

## 准备工作

- **Node.js 26.14.0 或更高版本**，或 **Cloudflare Workers**。本库无任何运行时依赖。
- iOS 端：一个 Apple Developer 账号，并在你的 App ID 上启用 **App Attest** 能力。
- Android 端：应用的**包名（package name）**以及**应用签名密钥（app signing key）**的 SHA-256（Play Console → 测试和发布 → 应用完整性 → 应用签名）。若使用 Play Integrity，还需在 Play Console 中开启该 API。

## 安装

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // 或 require(...)
```

## 集成架构一览

```mermaid
flowchart TB
    subgraph App["你的应用（iOS / Android）"]
        Client["AppCheckClient<br/>（参考客户端，复制到应用中）"]
    end
    subgraph Backend["你的后端"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["API 路由中间件<br/>appCheck.check / checkRequest"]
        API["你的 API 处理函数<br/>(caller.deviceId, caller.platform)"]
        Store[("存储<br/>设备密钥、已使用质询")]
    end
    Client -- "质询、认证、刷新" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

完整集成包含四个部分：

1. **配置服务**：使用 `createAppCheck(...)` 初始化一次，传入你的密钥、存储以及 `ios` 和 `android` 配置。[后端接入 →](/app-check-lib/zh-cn/guide/backend/)
2. **挂载交换路由**：将其挂载到 `/app-check/` 路径下，供应用获取质询和令牌。只需一次调用即可处理所有交换路由。
3. **校验每次 API 请求**：在中间件中于业务处理函数执行前校验请求。校验通过后即可拿到已验证的 `caller`。
4. **集成客户端**：在仓库中已提供 [iOS](/app-check-lib/zh-cn/guide/ios/)（Swift）和 [Android](/app-check-lib/zh-cn/guide/android/)（Kotlin）参考客户端，直接复制到你的应用中即可。

## 最小后端示例

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // 随机字符串，至少 32 个字符
  store: new MemoryStore(), // 仅适用于单进程；Redis 或 SQL 见“后端接入”
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // 来自 Play Console 的应用签名密钥
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // 推荐开启：要求设备密钥位于安全硬件中
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // 为保持示例简短，此处未限制请求体大小且提前读取：
    // 完整后端示例会限制大小，且仅在证明签名校验通过后才读取请求体。
    const body = Buffer.concat(await req.toArray());

    // 1. 交换路由：challenge、ios/attest、ios/assert、android/...、debug。
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. 其他路由：必须具备有效令牌与请求证明。
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // 仅在仅记录模式下会走到这里；见“上线生产”
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // 返回 4xx/5xx 以及 { error: { code, message } }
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

[backend 示例](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend) 是该文件的生产级版本，[后端接入](/app-check-lib/zh-cn/guide/backend/) 页面还提供了 Express、Hono 与 Cloudflare Workers 的用法。

## 运行后端示例

仓库自带一个可在本地直接运行的完整后端：

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && bun install
cp examples/backend/.env.example examples/backend/.env   # 复制后填入配置
bun run example:backend
```

它会在 `/app-check/` 下提供交换路由，并在 `/api/` 下提供一个简单的受保护 API。你可以将 iOS 或 Android 参考客户端指向该地址，或在模拟器中通过[调试令牌](/app-check-lib/zh-cn/guide/testing/#调试令牌)进行测试。

## 下一步

| 如果你想…… | 请阅读 |
| --- | --- |
| 先理解背后的核心机制 | [工作原理](/app-check-lib/zh-cn/guide/how-it-works/) |
| 正确配置服务端（存储、框架、多实例部署） | [后端接入](/app-check-lib/zh-cn/guide/backend/) |
| 为 iOS 应用接入 App Attest | [iOS 应用](/app-check-lib/zh-cn/guide/ios/) |
| 选择并配置 Play Integrity 或密钥认证 | [Android 应用](/app-check-lib/zh-cn/guide/android/) |
| 在模拟器、仿真器与调试构建中测试 | [开发与测试](/app-check-lib/zh-cn/guide/testing/) |
| 在不破坏旧版本应用的前提下安全上线 | [上线生产](/app-check-lib/zh-cn/guide/production/) |
| 用其他语言编写客户端（Flutter、React Native 等） | [HTTP 协议](/app-check-lib/zh-cn/reference/http-api/) |
| 让 AI 编程助手帮你完成集成 | [AI 编程助手 Skill](/app-check-lib/zh-cn/guide/ai-agents/) |
