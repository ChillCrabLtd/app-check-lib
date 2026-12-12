---
title: 开发与测试
description: "配置独立的开发服务器，为模拟器、仿真器和 CI 使用调试令牌，以及排查常见失败原因。"
---

生产环境的校验默认非常严格：从 Xcode 直接运行的构建、侧载 APK、iOS 模拟器以及 Android 模拟器都会被拒绝。请运行一台**独立的开发服务器**并放宽相应配置，切勿放宽生产环境配置。

## 不同构建类型所需的配置

| 构建类型 | iOS | Android |
| --- | --- | --- |
| 模拟器、仿真器、CI | 调试令牌 | 调试令牌 |
| 从 Xcode 运行到真机 | `ios.allowDevelopment: true` | 不适用 |
| 在真机运行调试构建（Android Studio） | 不适用 | 将调试密钥库 SHA-256 加入 `certificateSha256Digests`；若使用 Play Integrity，还需配置 `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Play Console 测试响应 | 不适用 | `playIntegrity.allowTestResponses: true` |
| TestFlight、Play 内部测试 | 生产环境配置 | 生产环境配置（使用 Play Console 中的应用签名密钥） |

以下是参考示例中的开发服务器配置写法：

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // 与生产环境不同的密钥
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
  exposeErrorDetails: development, // 在错误响应中返回具体原因
});
```

## 调试令牌

调试令牌是一段密钥（至少 32 个字符，UUID 即可），允许开发构建跳过设备认证直接换取应用令牌。任何持有它的人都能通过校验，因此请遵循以下原则：

- **仅在开发服务器**上配置 `debugTokens`；
- 为每位开发者或每个 CI 任务分配独立令牌，便于随时单独吊销；
- 严禁将其打入发布构建（iOS 使用 `#if DEBUG`，Android 使用 `BuildConfig.DEBUG`）。

```bash
uuidgen   # 每位开发者或每个 CI 任务各生成一个
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

通过调试令牌换取的令牌带有 `debug: true` 标记，且调用 API 时无需附带请求证明。**未配置** `debugTokens` 的服务端会直接拒绝此类令牌（即便双方共享同一个 `secret`），并对 `debug` 路由返回 `404`。

## 手动测试协议流程

拿到调试令牌后，可以直接用 `curl` 调用后端接口：

```bash
# 1. 用调试令牌换取 app check 令牌
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<one of debugTokens>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. 携带令牌调用受保护 API（调试令牌无需请求证明）
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## 测试你的后端

在自动化测试中，使用调试令牌是构造合法调用方最简单的方式。`MemoryStore` 和服务实例（`now` 选项）都支持注入自定义时钟，无需实际等待即可测试过期逻辑：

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
clock += 3601 * 1000; // 此时令牌已过期
```

## 故障排查

在开发服务器上开启 `exposeErrorDetails`，或在 `onEvent` 中记录 `event.reason`：其中的原因会精确指出哪一项校验失败。各错误码的含义与客户端处理建议请参阅[错误码参考](/app-check-lib/zh-cn/reference/errors/)页面。

| 现象 | 常见原因 |
| --- | --- |
| iOS `attestation_rejected`，"development-environment keys are not accepted" | 从 Xcode 运行的构建请求了未开启 `allowDevelopment` 的服务器 |
| iOS `attestation_rejected`，"attestation is for a different app" | `teamId` 或 `bundleId` 配置错误 |
| Android "app signing certificate is not accepted" | 填成了上传密钥或调试密钥的 SHA-256，而非应用签名密钥的 SHA-256 |
| Android "app recognition verdict UNRECOGNIZED_VERSION is not accepted" | 侧载构建：请在开发服务器上添加 `'UNRECOGNIZED_VERSION'` |
| Android "verdict is a Play Console test response" | 仅应在开发服务器上开启 `allowTestResponses` |
| Android "verified boot state is unverified" / "bootloader is unlocked" | 测试机已解锁引导加载程序：请换用已锁定的设备，或改用调试令牌 |
| `proof_invalid`，"proof signature is invalid" | Host 不一致（请配置 `proofHosts`）、路径或查询参数被改写，或 `Authorization` 在签名后被修改 |
| `proof_invalid`，"request body does not match the signed digest" | 有中间件在校验前解析并重新序列化了请求体 |
| `proof_invalid`，"proof timestamp is outside the accepted window" | 设备时钟偏差过大且期间未刷新令牌；客户端刷新令牌时会自动重新同步时钟 |
| 启动时报错 `misconfigured` | 查看错误消息，其中直接指明了出错的配置项 |
