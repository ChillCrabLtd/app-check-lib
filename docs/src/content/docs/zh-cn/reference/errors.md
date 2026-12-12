---
title: 错误码参考
description: "所有 AppCheckError 错误码、HTTP 状态码以及推荐的客户端处理方式一览。"
---

所有失败都会表现为 `AppCheckError`，包含错误码 `code`、固定的 HTTP 状态码 `status`、可安全返回给客户端的通用提示 `publicMessage`，以及仅供内部日志使用的详细原因 `message`。调用 `appCheck.errorResult(error)` 可将任意错误转换为标准响应：

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

4xx 错误码用于指示客户端采取相应动作；5xx 错误码指向服务端问题，包括配置错误、代码 Bug 或上游服务不可达。

## 交换路由（`/app-check/*`）

| 错误码 | 状态码 | 含义 | 客户端建议处理方式 |
| --- | --- | --- | --- |
| `invalid_request` | 400 | 字段缺失、格式有误或超出长度限制 | 修复客户端逻辑；切勿原样重试 |
| `payload_too_large` | 413 | 请求体超出大小上限 | 修复客户端逻辑 |
| `invalid_challenge` | 400 | 质询已过期、已使用或并非由当前服务器签发 | 重新获取质询后重试 |
| `attestation_rejected` | 403 | 认证未通过某项校验（应用、设备、环境或自定义策略） | 切勿死循环重试；具体原因请查看服务端日志 |
| `assertion_rejected` | 403 | 刷新签名校验失败（密钥不匹配，或 iOS 断言被重放） | 通常为客户端 Bug；若持续出现，请重新认证新密钥 |
| `unknown_key` | 401 | 服务端不认识该密钥（已过期、已被删除或从未注册） | 丢弃旧密钥，认证一把新密钥 |
| `reattestation_required` | 401 | 密钥已到重新认证周期，或服务端安全策略已变更 | 丢弃旧密钥，认证一把新密钥 |
| `provider_unavailable` | 503 | Google API 或 Android 吊销列表暂时不可达 | 退避重试，并遵守 `Retry-After` |
| `platform_not_configured` | 404 | 服务端未配置 `ios`、`android`，或未启用对应的 Android 认证流程 | 检查并修复服务端或客户端配置 |
| `not_found` | 404 | 未知路由，或在未启用调试令牌的服务器上访问 `debug` 路由 | 检查请求 URL |
| `method_not_allowed` | 405 | 未使用 `POST` 方法 | 改用 `POST` |

## API 请求校验（`check`、`checkRequest`）

| 错误码 | 状态码 | 含义 | 客户端建议处理方式 |
| --- | --- | --- | --- |
| `token_missing` | 401 | 缺少 `X-App-Check` 请求头 | 获取令牌 |
| `token_invalid` | 401 | 签名无效、签发方不匹配，或当前服务不接受调试/开发令牌 | 丢弃令牌，刷新后重试一次 |
| `token_expired` | 401 | 令牌已过期 | 刷新后重试一次 |
| `proof_missing` | 401 | 缺少 `X-App-Check-Proof` 请求头 | 对请求签名 |
| `proof_invalid` | 401 | 签名无效、主机名不匹配、请求体摘要不一致、时间戳超出窗口或 nonce 重复使用 | 刷新令牌（同步时钟），重新签名并重试一次 |
| `payload_too_large` | 413 | 请求体超出证明校验的 `maxBodyBytes` 上限 | 在上传路由上使用 `verifyBody: false` |

## 服务端错误码

| 错误码 | 状态码 | 含义 |
| --- | --- | --- |
| `misconfigured` | 500 | 配置无效时由 `createAppCheck` 在启动阶段抛出，或在运行时错误调用 API 时抛出（例如调用 `check` 时未传 `body`） |
| `internal_error` | 500 | 未预期的内部错误，例如存储服务故障。原始错误位于 `onEvent` 的 `error` 字段中 |

## 查看具体失败原因

响应体中的 `message` 刻意保持笼统，避免攻击者根据细节反复试探。如需查看具体失败原因：

- 在 `onEvent` 中记录 `event.reason`（始终可用）；或
- 仅在**开发**服务器上设置 `exposeErrorDetails: true`，将详细原因写入响应体。
