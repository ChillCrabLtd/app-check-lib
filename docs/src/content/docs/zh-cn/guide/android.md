---
title: Android 应用
description: "在 Google Play Integrity 与 Android 密钥认证之间做出选择，配置服务端，并集成 Kotlin 参考客户端。"
---

Android 端采用两种认证方式中的**一种**，由服务端决定。仓库提供的参考客户端 [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) 及 [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt) 同时支持这两种方式（`minSdk 24`）。

## 1. 选择认证流程

```mermaid
flowchart TD
    Q1{应用是否仅通过<br/>Google Play 分发？}
    Q1 -- 是 --> Q2{是否需要 Google 对应用二进制<br/>和设备的完整性判定？}
    Q1 -- "否（其他商店、侧载、<br/>无 Google Play 设备）" --> KA[密钥认证<br/>android.keyAttestation]
    Q2 -- 是 --> PI[Play Integrity + hardwareKey<br/>android.playIntegrity]
    Q2 -- "否，硬件级证明已足够" --> KA
```

| | Play Integrity (`playIntegrity`) | 密钥认证 (`keyAttestation`) |
| --- | --- | --- |
| 设备是否需要 Google Play | 是 | 否 |
| 校验来自 Play 的精确二进制包 | 是（`PLAY_RECOGNIZED`） | 否：校验包名与签名证书 |
| 设备判定来源 | Google（`MEETS_DEVICE_INTEGRITY` 等） | 安全硬件（引导加载程序已锁定、已验证启动） |
| 每次认证的网络调用 | Google Play；启用 `googleApi` 时还需调用 Google API | 无 |
| 配额 | Play Integrity 每日配额 | 无 |

服务端严格只接受其中一种流程。如果日后需要切换，此前通过另一种流程注册的设备会自动重新走新的认证流程。

## 2. 应用签名证书

两种流程都会校验应用是否由**你的**密钥签名。请获取**应用签名密钥（app signing key）**的 SHA-256：若启用了 Play 应用签名，那是 Google 托管的应用签名密钥，而不是你的上传密钥（upload key）。

- Play Console → 测试和发布 → 应用完整性 → **应用签名** → 应用签名密钥证书 → SHA-256。
- 对于调试构建，可使用调试密钥库：

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // 支持带或不带冒号的十六进制，或 base64
```

## 3a. Play Integrity

### Play Console 配置

1. 进入 Play Console → 应用完整性 → **Play Integrity API**：开启该服务并关联一个 Google Cloud 项目。
2. 选择服务端解码令牌的方式：

| | `responseKeys`（推荐起步方案） | `googleApi` |
| --- | --- | --- |
| 解码位置 | 你的服务端本地解码 | 调用 Google 的 `decodeIntegrityToken` |
| 支持的请求类型 | 经典请求（客户端默认） | 经典请求与标准请求 |
| 配置步骤 | Play Console → 应用完整性 → Play Integrity API → 响应加密 → 下载**解密密钥**与**验证密钥** | 在已关联的 Cloud 项目中创建服务账号 |
| 调用成本 | 本地解码零配额消耗 | 每次解码均计入配额：建议设置 `maxDecodesPerMinute` |

### 服务端配置

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // 或者：googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // 推荐开启：要求设备密钥位于安全硬件中
  },
},
```

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | 开发服务器可加入 `'UNRECOGNIZED_VERSION'` 以允许侧载测试包 |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` 更严格；`MEETS_BASIC_INTEGRITY` 会放行已 root 设备 |
| `requireLicensed` | `false` | 要求应用是从 Google Play 安装的 |
| `playProtect` | 未设置 | 例如 `['NO_ISSUES', 'NO_DATA']`；需先在后台开启 Play Protect 响应字段 |
| `hardwareKey` | 未设置 | 设为 `{}` 表示要求提交密钥的硬件证书链（客户端需配合 `attestKey = true`） |
| `reattestAfterSeconds` | 30 天 | 设备密钥刷新令牌多久后需重新获取判定结果；每次判定都会消耗配额 |
| `checkVerdict` | 未设置 | 追加自定义判定策略，例如检查 `appAccessRiskVerdict` |

:::tip[为什么要开启 hardwareKey]
Play Integrity 只能证明发出判定那一刻的应用和设备状态，并不能说明应用把密钥存放在哪里。启用 `hardwareKey` 后，应用还会一并提交来自安全硬件的密钥证书链，从而证明私钥无法被复制出设备，且硬件上报的应用身份一致、引导加载程序处于锁定状态。
:::

### 客户端集成

添加依赖，将两个 Kotlin 文件复制到你的应用中（修改包名），然后创建客户端：

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // 或更高版本
```

```kotlin
// Play Integrity 经典请求 + 硬件证书链（对应服务端 hardwareKey）
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// 标准请求（对应服务端 googleApi）
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. 密钥认证

### 服务端配置

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // 默认策略：TEE 或 StrongBox、锁定且已验证启动、开启吊销列表校验
},
```

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `bootStates` | `['verified']` | 如需支持 GrapheneOS 等自定义系统，可添加 `'self-signed'` 并配置 `selfSignedBootKeys` |
| `requireStrongBox` | `false` | 仅接受位于 StrongBox 安全芯片中的密钥（客户端需配合 `strongBox = true`） |
| `requireRemoteProvisioning` | `false` | 仅接受 RKP 认证密钥；可封堵 keybox 泄露风险，但会拒绝旧设备 |
| `minPatchLevel` | 未设置 | 允许的最旧安全补丁级别，格式 `YYYYMM` |
| `reattestAfterSeconds` | 30 天 | 每隔多久重新校验一次设备的启动状态 |
| `revocationList` | Google 官方列表 | 约每天拉取一次并缓存在存储中；设为 `false` 可关闭（不推荐） |
| `checkAttestation` | 未设置 | 追加自定义策略；回调上下文会告知该设备使用的是出厂密钥还是 RKP 密钥 |

在决定是否启用 `requireRemoteProvisioning` 之前，建议先做统计：在 `checkAttestation` 中记录 `context.provisioning`（并返回 `true`），观察一段时间后看看仍有多少用户在使用出厂密钥。

### 客户端集成

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

该流程无需引入 Play Integrity 依赖（也无需复制 `PlayIntegrity.kt`）。

## 4. 为 API 请求签名

客户端的每个方法都会执行网络、Keystore 或 Play 相关的阻塞操作：请务必在后台线程或协程调度器中调用，切勿在主线程调用。配合 OkHttp 时，使用**网络拦截器（network interceptor）**可以为每次实际发出的请求签名，包括 OkHttp 自动触发的重试和重定向：

```kotlin
val client = OkHttpClient.Builder().addNetworkInterceptor { chain ->
    val request = chain.request()
    val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() }
    val url = request.url
    val query = url.encodedQuery?.takeIf { it.isNotEmpty() }
    val pathAndQuery = url.encodedPath + (query?.let { "?$it" } ?: "")
    val host = (if (':' in url.host) "[${url.host}]" else url.host) + ":${url.port}"
    val signed = request.newBuilder()
    if (body != null) signed.method(request.method, body.toRequestBody(request.body?.contentType()))
    appCheck.headers(host, request.method, pathAndQuery, body, request.header("Authorization"))
        .forEach { (name, value) -> signed.header(name, value) }
    chain.proceed(signed.build())
}.build()
```

请在应用拦截器或 `Authenticator` 中设置 `Authorization` 请求头，确保网络拦截器签名时该请求头已就绪。

收到 401 且错误码以 `token_` 开头或为 `proof_invalid` 时，调用 `appCheck.invalidateToken()` 并重试一次。

## 客户端已为你处理的工作

- 在 Android Keystore（按需使用 StrongBox）中生成 P-256 密钥，并在需要证书链的流程中绑定质询。
- 针对 `hash(challenge + public key)` 请求 Play Integrity 判定结果，使判定结果与当前密钥牢牢绑定。
- 持久化服务端返回的 `keyId`，使用 `android/assert`（仅做签名，不消耗配额）刷新令牌，并在遇到 `unknown_key` 或 `reattestation_required` 时自动重新认证。
- 对临时性故障（网络异常、429、5xx）执行短退避重试。

## 模拟器

模拟器无法通过以上任一流程。请为调试构建提供[调试令牌](/app-check-lib/zh-cn/guide/testing/#调试令牌)：

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```
