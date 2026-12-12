---
title: 上线生产
description: "通过仅记录模式安全灰度上线应用认证，核对生产环境检查清单，并持续监控关键信号。"
---

在已有 API 前引入应用认证是一次渐进式发布，而不是一键开关：尚未升级的旧版本应用、无法通过认证的设备以及潜在配置疏漏，往往只有在真实流量下才会暴露出来。本库为此专门提供了**仅记录模式（log-only mode）**。

## 以仅记录模式灰度上线

```mermaid
flowchart LR
    A["1. 在新版本应用中<br/>发布客户端"] --> B["2. 服务端：enforce: false<br/>（仅记录模式）"]
    B --> C["3. 观察 onEvent 日志<br/>排查失败的版本和设备"]
    C --> D["4. 先在敏感路由上<br/>开启强制校验"]
    D --> E["5. 全局开启<br/>enforce: true"]
```

配置 `enforce: false` 后，未通过 `check` 或 `checkRequest` 校验的请求**不会**被拒绝：本库会通过 `onEvent` 上报该事件（携带 `enforced: false`），并向业务代码返回 `{ verified: false }`（不包含 `caller`）。注意，交换路由本身绝不会放宽：认证失败的设备无论如何都拿不到令牌。

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller 可信
} else {
  // 按引入 app check 之前的方式放行，但不要授予任何额外信任：
  // 不发放奖励，也不要信任令牌中的限流身份
}
```

即使全局处于仅记录模式，涉及敏感权益的路由也可以单独开启强制校验：

```ts
await appCheck.check(input, { enforce: true }); // 无论全局配置如何，校验失败即抛出异常
```

当日志表明当前活跃的应用版本均能正常通过校验后，即可将 `enforce` 设为 `true`（默认值），并引导或强制未集成客户端的旧版本升级。

## 生产环境检查清单

- [ ] `APP_CHECK_SECRET` 足够随机，且开发环境与生产环境相互独立。
- [ ] 生产环境未开启 `allowDevelopment`、`debugTokens`、调试密钥库摘要、`UNRECOGNIZED_VERSION` 或 `allowTestResponses`。
- [ ] `certificateSha256Digests` 填写的是 Play Console 中的**应用签名密钥**。
- [ ] 多实例部署共用同一份存储，且其 `add` 方法具备原子性。
- [ ] 已配置限流：`/app-check/*` 按 IP 限流，业务 API 按 `caller.deviceId` 限流。
- [ ] 已开启 `oneTimeProofs`（需共享存储），或在非幂等操作上使用了幂等键；否则被截获的请求在 `proofMaxAgeSeconds`（60 秒）内仍可被重放。
- [ ] 所有负责校验令牌的服务均已在 `proofHosts` 中列出公开 API 主机名。
- [ ] `onEvent` 已接入拒绝日志记录与 `warning` 告警，且 `exposeErrorDetails` 保持关闭。
- [ ] 仅记录模式确认当前应用版本通过后，已开启 `enforce`（默认值）。
- [ ] Android 若使用 Play Integrity，已开启 `hardwareKey`（客户端同步配置 `attestKey = true`）。
- [ ] Android 每日 Play Integrity 认证次数在应用配额范围内；若使用 `googleApi`，已通过 `maxDecodesPerMinute` 限制解码速率。
- [ ] Android 若使用密钥认证，吊销列表保持及时更新，并已对其过期警告配置告警通知。

## 监控指标

请在日志或监控面板中持续关注以下信号（均来自 `onEvent`）：

| 信号 | 可能原因 |
| --- | --- |
| 单一平台 `attestation_rejected` 激增 | 配置变更、新系统版本发布或遭遇攻击：请查看 `reason` |
| 大量出现 `unknown_key` / `reattestation_required` | 密钥自然过期（`keyTtlSeconds`、`reattestAfterSeconds`），或存储发生数据丢失 |
| `provider_unavailable` | Apple、Google 或吊销列表暂时不可达；客户端会自动退避重试 |
| `internal_error`、`misconfigured` | 服务端自身代码 Bug 或配置异常 |
| 交换路由出现 `warning` | 例如 Android 吊销列表连续多日未能成功刷新 |
| 单个 `caller.deviceId` 请求量异常偏高 | 单台设备正在发起滥用：按设备维度限流可有效拦截 |

## 吊销某台设备

设备密钥记录以 `deviceId` 为键保存在存储中。删除该键即可阻止该密钥继续刷新令牌：

```ts
await store.delete(caller.deviceId); // 例如 "ios:…" 或 "android:…"
```

已签发的令牌在自然过期前（默认一小时）仍然有效，且应用之后还可以重新认证一把新密钥并获得新的 `deviceId`。若要彻底封禁某个用户，应封禁其**用户账号**，而非仅删除设备 ID。

## 值得了解的默认配置

| 配置项 | 默认值 | 含义 |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | 令牌有效期（秒） |
| `challengeTtlSeconds` | 300 | 质询有效期（秒） |
| `proofMaxAgeSeconds` | 60 | 请求证明时间戳与服务端时钟允许的最大偏差（秒） |
| `clockSkewSeconds` | 60 | 证书与令牌时间戳的时钟容差（秒） |
| `oneTimeChallenges` | 有存储时为 `true` | 每个质询仅接受一次 |
| `oneTimeProofs` | `false` | 拒绝在证明时间窗口内原样重放同一请求 |
| `ios.keyTtlSeconds` | 90 天 | 超过此时长未使用的 iOS 密钥将被清除 |
| `android.*.reattestAfterSeconds` | 30 天 | Android 密钥重新执行完整认证的周期 |
