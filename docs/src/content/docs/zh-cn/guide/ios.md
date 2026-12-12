---
title: iOS 应用
description: "启用 Apple App Attest，并将 Swift 参考客户端集成到你的 iOS 应用中。"
---

在 iOS 平台上，本库使用 **App Attest**。仓库内置了一份参考客户端 [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift)：单文件、支持 iOS 15+、不依赖任何第三方库，直接复制到你的应用即可。

## 1. 启用 App Attest

1. 在 Apple Developer 后台打开你的 App ID，启用 **App Attest** 能力。
2. 在 Xcode 中为应用 Target 添加 **App Attest** 能力。Xcode 会自动写入 `com.apple.developer.devicecheck.appattest-environment` entitlement。
3. 记下你的 **Team ID**（10 位字符的 App ID 前缀）和 **bundle ID**。

## 2. 配置服务端

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // 也可传数组，例如包含主应用和扩展程序
}
```

| 配置项 | 默认值 | 何时调整 |
| --- | --- | --- |
| `allowDevelopment` | `false` | 在开发服务器上设为 `true`，以允许从 Xcode 直接运行的构建（App Attest 开发环境） |
| `keyTtlSeconds` | 90 天 | 超过该时长未使用的密钥将被遗忘，应用随后会重新认证新密钥 |
| `reattestAfterSeconds` | 未设置 | 按固定周期强制重新认证（例如 180 天） |
| `allowedValidationCategories` | 未设置 | 仅允许指定构建来源：App Store (4)、TestFlight (2)、development (3) 或 ad hoc/enterprise (5) |
| `checkAttestation` | 未设置 | 对新密钥追加自定义策略，例如检查 Apple 收据中的反欺诈指标 |

## 3. 使用客户端

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // 必须在签名前设置
request = try await appCheck.authorized(request) // 自动添加 X-App-Check 和 X-App-Check-Proof
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` 会在需要时自动获取令牌（首次执行认证，后续使用断言刷新），并对当前请求精确签名。请务必在调用它**之前**设置好请求体和 `Authorization` 请求头，因为两者都会参与签名。

### 处理 401 响应

```swift
// errorCode(from:) 由你自行实现：从响应体中解析 { "error": { "code": "…" } }。
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // 重新授权（每次重试都会生成新的证明）并重试一次
}
```

当设备时钟在上次刷新后发生较大偏移时，也可能触发 `proof_invalid`：获取新令牌即可重新同步时钟。请只重试**一次**，若第二次仍失败则是真正的拒绝。

## 客户端已为你处理的工作

```mermaid
flowchart TD
    A[authorized 请求] --> B{令牌是否仍有效？}
    B -- 是 --> S[使用密钥对请求签名]
    B -- 否 --> C{密钥是否已注册？}
    C -- 是 --> D[ios/assert：对质询签名]
    C -- 否 --> E[generateKey + 向 Apple 调用 attestKey]
    E --> F[ios/attest]
    D -- unknown_key / reattestation_required --> E
    D --> S
    F --> S
```

- **并发控制：** 多个并发请求会共享同一次刷新过程；绝不会出现用与令牌不匹配的密钥签名的情况。
- **响应丢失容错：** 一把密钥只能向 Apple 认证一次。如果 `ios/attest` 的响应在网络中丢失，客户端会先用同一份认证数据重试，随后再回退为用该密钥刷新。
- **Apple 服务暂不可用：** 遇到 `DCError.serverUnavailable` 时会保留已生成的密钥并在稍后重试，而不是盲目创建新密钥（避免额外消耗 Apple 调用）。
- **时钟同步：** 证明中的时间戳使用服务端时钟，客户端会根据每次令牌响应中的 `expiresAt - expiresIn` 自动推算。

## 模拟器与 CI

iOS 模拟器不支持 App Attest。请为调试构建提供[调试令牌](/app-check-lib/zh-cn/guide/testing/#调试令牌)：

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

切勿将调试令牌编译进发布（Release）构建中。

## 构建类型与环境对照

| 构建类型 | App Attest 环境 | 服务端配置 |
| --- | --- | --- |
| 从 Xcode 运行 | development | `allowDevelopment: true`（仅限开发服务器） |
| TestFlight | production | 生产环境配置 |
| App Store | production | 生产环境配置 |
| 模拟器 | 不可用 | 调试令牌 |

未开启 `allowDevelopment` 的服务端会拒绝开发环境密钥签发的令牌，即使两者共用同一个 `secret`。

## 灰度上线

Apple 建议循序渐进地引入 App Attest，因为短时间内激增的新密钥认证请求可能触发 Apple 限流。建议先从[仅记录模式](/app-check-lib/zh-cn/guide/production/#以仅记录模式灰度上线)开始：让用户在几天内逐步完成密钥注册，在此期间不会拦截任何请求。
