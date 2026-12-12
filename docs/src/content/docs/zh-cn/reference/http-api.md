---
title: HTTP 协议
description: "交换路由、令牌响应与请求证明签名的传输格式说明，适用于使用其他语言或框架自行实现客户端。"
---

本页说明参考客户端发送的完整协议内容，方便你使用其他语言或框架（如 Flutter、React Native、Kotlin Multiplatform 等）自行实现客户端。生成硬件密钥以及调用 App Attest 或 Play Integrity 等设备侧操作必须在原生层完成，其余部分均为标准的 HTTPS 与 JSON 交互。

仓库中的参考客户端就是本页协议的可执行参考实现：[Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift)、[Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt)。

## 通用约定

- 所有交换路由均为 `POST <base>/<route>`，请求体为 JSON 对象，其中 `<base>` 为后端挂载路径（例如 `https://api.example.com/app-check`）。
- 所有二进制值均采用 **base64** 编码（标准或 URL-safe 均可，填充符 `=` 可选）。
- 成功响应状态码为 `200`，响应体为 JSON。失败响应状态码为 4xx 或 5xx，响应体格式为 `{ "error": { "code": "…", "message": "…" } }`，详见[错误码参考](/app-check-lib/zh-cn/reference/errors/)。
- 质询字符串是**不透明值**：请原样使用收到的字符串。凡是要求“对质询签名”的地方，均指对其 UTF-8 字节签名。

## 令牌响应

所有签发令牌的路由均返回如下结构：

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| 字段 | 含义 |
| --- | --- |
| `token` | 调用 API 时放在 `X-App-Check` 请求头中发送 |
| `expiresIn` | 距离过期的剩余秒数。建议在过期前数分钟提前刷新 |
| `expiresAt` | Unix 秒级时间戳。**服务端时钟 = `expiresAt - expiresIn`**：用于生成请求证明时间戳 |
| `keyId` | 仅限 Android 认证响应：设备密钥的标识符，供后续 `android/assert` 调用使用 |

## `challenge`

请求体：`{}`。响应体：`{ "challenge": "…", "expiresIn": 300 }`。每次认证或刷新前都必须获取一个新的质询；每个质询仅接受一次。

## iOS

### `ios/attest`

```json
{ "keyId": "<from generateKey>", "challenge": "<challenge>", "attestation": "<base64>" }
```

`attestation` 为 `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))` 的返回值。

### `ios/assert`

```json
{ "keyId": "<attested keyId>", "challenge": "<new challenge>", "assertion": "<base64>" }
```

`assertion` 为 `generateAssertion(keyId, clientDataHash: SHA256(challenge))` 的返回值。若收到 `unknown_key` 或 `reattestation_required`，请生成并认证一把新密钥。

## Android

### `android/play-integrity`

```json
{
  "challenge": "<challenge>",
  "integrityToken": "<Play Integrity token>",
  "publicKey": "<base64 SubjectPublicKeyInfo of the P-256 device key>",
  "signature": "<base64 ECDSA-SHA256 signature of the challenge by the device key>",
  "certificateChain": ["<base64 DER, leaf first>", "…"],
  "packageName": "com.example.app"
}
```

- 请求完整性令牌时，将 nonce（经典请求）或 request hash（标准请求）设为
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))`（不带填充符），其中 `publicKey` 为 SubjectPublicKeyInfo 字节。本库将其导出为 `playIntegrityRequestHash(challenge, publicKey)`。
- 开启 `hardwareKey` 时必须提供 `certificateChain`：创建密钥时需调用 `setAttestationChallenge(challenge as UTF-8)`，并提交 `KeyStore.getCertificateChain(alias)`。
- `packageName` 为可选字段；当服务端使用 `googleApi` 且同时服务多个包名时需要传入。
- 签名可采用 DER 编码（`java.security.Signature` 的默认输出）或原始 `r ‖ s` 格式（64 字节）。

### `android/key-attestation`

```json
{
  "challenge": "<challenge>",
  "certificateChain": ["<base64 DER, leaf first>", "…"],
  "signature": "<base64 ECDSA-SHA256 signature of the challenge by the device key>",
  "packageName": "com.example.app"
}
```

密钥必须是在 Android Keystore 中生成的 EC P-256 密钥，且创建时调用了 `setAttestationChallenge(challenge as UTF-8)`。

### `android/assert`

```json
{ "keyId": "<keyId from the attestation response>", "challenge": "<new challenge>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<one of the server's debugTokens>", "platform": "ios" }
```

当服务端未配置任何调试令牌时，该路由返回 `404`。

## API 请求

每个受保护的 API 请求都需要携带两个请求头：

| 请求头 | 值 |
| --- | --- |
| `X-App-Check` | 令牌 |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>`（使用调试令牌时无需提供） |

| 组成部分 | 说明 |
| --- | --- |
| `timestamp` | **按服务端时钟计算**的 Unix 秒级时间戳（偏差需在 60 秒以内） |
| `nonce` | 16 字节随机数，无填充 base64url 编码（服务端接受 16 至 64 个字符） |
| `bodyDigest` | 请求体精确字节的 SHA-256（无请求体时为空字节序列的 SHA-256），使用 base64 或 base64url 编码，需与参与签名的值完全一致 |
| `signature` | 见下文 |

待签名消息由以下各行以 `\n` 拼接而成，末尾不带换行符：

```text
app-check-proof:v1
<host>
<METHOD>
<path and query>
<timestamp>
<nonce>
<bodyDigest>
<authorizationDigest>
```

| 行内容 | 规则 |
| --- | --- |
| `host` | 小写、无末尾点号，端口为 80 或 443 时省略端口号；IPv6 地址需放在方括号中 |
| `METHOD` | 大写 HTTP 方法名 |
| `path and query` | 与实际发送路径完全一致，例如 `/api/orders?page=2`；无查询参数时不得保留 `?` |
| `authorizationDigest` | 去除首尾空格与制表符后的 `Authorization` 请求头值的 SHA-256，无填充 base64url 编码；若无该请求头，则为空字符串的 SHA-256 |

**签名方式：**

- **iOS：** `base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`。
- **Android：** 使用设备密钥计算 `base64(ECDSA-SHA256(message as UTF-8))`（DER 或原始 `r ‖ s` 格式均可）。

本库导出了 `createProofMessage` 与 `proofAuthorizationDigest`，并且 [`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) 中包含测试向量（参考客户端注释中也附带了同一测试向量），可供你逐字节校验自己的实现。

## 客户端实现检查清单

- 将令牌与其绑定的设备密钥成对保存；绝不使用与当前令牌不匹配的密钥签名。
- 在 `expiresAt` 之前提前数分钟刷新令牌；多个并发请求应共享同一次刷新。
- 遇到 `401` 且错误码为 `token_*` 或 `proof_invalid` 时：丢弃旧令牌、重新获取令牌、重新对请求签名并重试**一次**。
- 遇到 `unknown_key` 或 `reattestation_required` 时：丢弃旧密钥，生成并认证一把新密钥。
- 遇到 `invalid_challenge` 时：重新获取质询。
- 遇到 `429`、`503`（`provider_unavailable`）或网络错误时：执行退避重试，并遵守 `Retry-After` 响应头。
- 每次尝试（包括重试与重定向）都必须重新生成证明签名：在开启 `oneTimeProofs` 时，重复发送的证明会被直接拒绝。
