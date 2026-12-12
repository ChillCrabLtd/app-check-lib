---
title: 工作原理
description: "了解 Apple App Attest、Google Play Integrity 与 Android 密钥认证如何证明请求来自运行在真实设备上的正版移动应用。"
---

本页不要求具备安全背景，将介绍你的后端如何区分真正的应用与其他一切调用方。内容涵盖本库所依赖的三项核心技术——Apple App Attest、Google Play Integrity 与 Android 密钥认证，以及本库如何将它们转化为覆盖每一次 API 请求的高效校验。

## 面临的问题

你的移动应用通过互联网与 API 通信，但其他人也同样可以：

- 编写脚本重放从应用网络流量中抓取的请求；
- 篡改并重新打包你的应用，植入作弊工具或广告；
- 在模拟器集群中运行你的应用进行批量自动化操作；
- 从应用的二进制文件中提取出 API 密钥。

在应用中硬编码 API 密钥或隐藏所谓“秘钥”都无法阻止这些行为。凡是随应用分发的任何内容都可以被提取，一旦提取即可在任意位置滥用。

你真正需要的是让请求自身证明：**“我来自你发布的正版应用，并且运行在真实、未被篡改的设备上。”**

## 核心思路：让手机硬件来担保

现代手机都配备了一块独立的小型芯片，或主芯片上的隔离区域，即便是手机自身的操作系统也无法读取其中的内容：

- iPhone 和 iPad 上的 **Secure Enclave（安全隔区）**；
- Android 设备上的 **TEE**（可信执行环境）或 **StrongBox** 安全芯片。

它可以生成一对加密密钥，其中私钥永远不会离开芯片。应用可以请求芯片对数据签名，但任何人都无法将私钥复制出来，哪怕完全控制了整部手机也不行。

第二个要素是受信任的第三方（Apple 或 Google），它已经核验过该芯片和该应用，并愿意出具一份带有签名的声明。这份签名声明就是**认证（attestation）**。

:::tip[一个类比]
可以把它想象成公证处。手机芯片就像一个拥有无法伪造指纹的人（密钥）。Apple 或 Google 就像公证人，先核验此人的身份并盖章出具证明：“该指纹属于运行在真机上的正版应用 X”。此后，每封信上附带的新鲜指纹（每次请求的签名）就足以证明写信人的身份。
:::

## Apple App Attest (iOS)

App Attest 是 Apple DeviceCheck 框架的一部分。

```mermaid
sequenceDiagram
    autonumber
    participant App as 你的 iOS 应用
    participant SE as Secure Enclave
    participant Apple as Apple 服务器
    participant API as 你的后端
    App->>SE: 创建新密钥
    App->>API: 请求质询（challenge）
    API-->>App: 质询（随机值，5 分钟有效）
    App->>Apple: 针对该质询认证此密钥
    Apple->>SE: 校验设备与应用
    Apple-->>App: 认证：由 Apple 签名的证书链
    App->>API: keyId + challenge + attestation
    API->>API: 校验 Apple 签名、App ID 与质询
    API-->>App: 令牌（Token）
```

**Apple 的认证能证明什么：**

- 该密钥位于一台**正版 Apple 设备**的 Secure Enclave 中。
- 该密钥由**你的应用**创建：Apple 会将你的 App ID（`<Team ID>.<bundle ID>`）写入其中。重签名或被篡改的应用会具有不同的身份，或者根本无法获得有效认证。
- 它是**新鲜的**：其中包含服务端刚刚签发质询的哈希值，因此旧认证无法被重放。

**认证完成后**，应用无需再次联系 Apple。它会使用同一个密钥对数据签名（称为“断言 / assertion”），且每次签名都带有单调递增的计数器，因此旧签名无法再次提交。

Apple 维护两套环境。从 Xcode 运行的构建会在 **development**（开发）环境中认证，而 App Store、TestFlight 和 ad hoc 构建则在 **production**（生产）环境中认证。除非你显式允许（`ios.allowDevelopment`），否则本库会拒绝开发环境密钥。

:::note[App Attest 无法做到什么]
它证明的是“哪个应用”和“哪台设备”，但不能证明应用在此刻完全未受干扰：在越狱设备上，攻击者仍可能驱动你的正版应用（例如通过 Hook 工具），让它对攻击者想要的内容签名。因此，按设备维度限流以及业务逻辑层面的校验依然不可或缺。
:::

## Google Play Integrity (Android)

Play Integrity 是一项 Google Play 服务。应用向设备上的 Google Play 请求一份**完整性判定结果（integrity verdict）**：一个由 Google 签名并加密的令牌，用于描述该应用和该设备的状态。

```mermaid
sequenceDiagram
    autonumber
    participant App as 你的 Android 应用
    participant KS as Android Keystore
    participant Play as Google Play
    participant API as 你的后端
    App->>API: 请求质询（challenge）
    API-->>App: 质询（challenge）
    App->>KS: 创建设备密钥
    App->>Play: 针对 hash(challenge + 设备密钥) 请求判定结果
    Play-->>App: 完整性令牌（由 Google 签名并加密）
    App->>API: challenge + 令牌 + 公钥 + 签名
    API->>API: 解密并校验判定结果、哈希与签名
    API-->>App: 令牌 + keyId
```

**判定结果包含哪些信息：**

| 判定字段 | 含义 | 默认策略 |
| --- | --- | --- |
| `appRecognitionVerdict` | `PLAY_RECOGNIZED`：与 Google Play 分发的完全一致的二进制包。`UNRECOGNIZED_VERSION`：包名和签名证书属于你，但 Play 从未见过该构建版本 | 仅允许 `PLAY_RECOGNIZED` |
| 应用签名证书 | 应用签名密钥的 SHA-256 摘要 | 必须与你的配置匹配 |
| `deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY`：经 Play 认证的正版 Android 设备。`MEETS_STRONG_INTEGRITY`：额外具备硬件级启动完整性与近期安全补丁。`MEETS_BASIC_INTEGRITY`：设备可能已 root 或解锁 | `MEETS_DEVICE_INTEGRITY` |
| `appLicensingVerdict` | 是否从 Google Play 安装或购买 | 默认不要求 |
| 请求哈希或 nonce | 应用请求该判定结果时绑定的内容 | 必须匹配本次质询与该设备密钥 |

本库将判定结果**同时**绑定到服务端的质询与应用的设备密钥：应用向 Play 请求的是针对 `hash(challenge + public key)` 的判定结果。在一台手机上获得的判定结果，无法复用到位于别处的另一把密钥上。

**两种解码令牌的方式。** Google 会加密判定结果。对于*经典（classic）*请求，你的服务端可以使用从 Play Console 下载的**响应密钥（response keys）**在本地自行解密（无需调用 Google 接口）。或者，也可以使用 Google 的 `decodeIntegrityToken` API（通过 Google Cloud 服务账号）同时解码经典请求与*标准（standard）*请求。

**配额。** 每次获取判定结果都会消耗应用每日的 Play Integrity 配额（默认 10,000 次）。正因如此，设备只需认证一次，后续即可使用设备密钥免费刷新令牌。

:::caution[建议开启 hardwareKey]
Play Integrity 为应用和设备背书，但并不保证应用密钥的存放位置。启用 `playIntegrity.hardwareKey` 后，应用还会一并提交该密钥的硬件证书（见下一节），让服务端确信私钥无法被复制出设备。强烈建议在生产环境开启。
:::

## Android 密钥认证

配备安全硬件的 Android 设备可以**仅凭硬件自身**证明密钥属性，无需 Google Play，也无需任何网络请求。该特性自 Android 7 起提供；参考 Android 客户端同样以 `minSdk 24` 为目标。

当应用在 Android Keystore 中传入*认证质询（attestation challenge）*创建密钥时，TEE 或 StrongBox 会为该密钥签发一条**证书链**：

```mermaid
flowchart LR
    Root["Google 硬件<br/>认证根证书"] --> Inter["中间 CA<br/>(Google 或设备厂商)"]
    Inter --> Attest["设备认证密钥<br/>(出厂预置或远程密钥配置)"]
    Attest --> Leaf["你的应用密钥<br/>+ 密钥描述信息"]
```

叶子证书携带由安全硬件写入的**密钥描述（key description）**：

- 应用传入的**质询**（保证新鲜性）；
- 创建该密钥的应用的**包名与签名证书摘要**；
- **已验证启动（verified boot）状态**：引导加载程序是否已锁定，操作系统是否由设备厂商签名；
- **安全级别**：TEE 或 StrongBox（拒绝软件密钥）；
- 操作系统**安全补丁级别**。

服务端会将证书链一直校验至 Google 公布的根证书。该流程可离线工作且没有配额限制，也适用于未安装 Google Play 的设备，因此是在 Play Store 之外分发应用的理想选择。

:::caution[泄露的 keybox]
较旧的设备在出厂时写入了认证密钥（称为“keybox”），其中部分密钥已经泄露。在 Google 吊销泄露的密钥之前，持有者可以伪造认证。本库会自动检查 Google 的吊销列表。如需最高强度的保障，可开启 `requireRemoteProvisioning`，仅接受通过远程密钥配置（RKP）签发的密钥——这类密钥由 Google 短期签发且可按设备单独吊销，但会导致不支持 RKP 的旧设备被拒绝。
:::

## 如何选择

| | App Attest | Play Integrity | 密钥认证 |
| --- | --- | --- | --- |
| 平台 | iOS 14+（参考客户端示例要求 iOS 15+） | 具备 Google Play 的 Android | Android（无论是否有 Google Play） |
| 背书方 | Apple | Google Play | 经 Google 认证的设备安全硬件 |
| 证明应用身份 | Team ID + bundle ID | 包名 + 签名证书 + Play 分发的精确二进制包 | 包名 + 签名证书 |
| 证明设备可信 | 正版 Apple 设备 | 经 Play 认证且未被篡改的设备 | 引导加载程序已锁定、已验证启动的操作系统 |
| 每次认证的网络调用 | Apple | Google Play（若启用 `googleApi` 还需调用 Google API） | 无 |
| 配额 | 无按应用计数的配额，但 Apple 可能会对突发大量新密钥限流：建议灰度放量 | 每日配额（默认 10,000） | 无 |
| 配置项 | `ios` | `android.playIntegrity` | `android.keyAttestation` |

在 Android 上只能配置上述两种流程中的**其中一种**。如果同时接受两者，攻击者就会挑选较弱的那一条路径。

## 本库的增强机制：一次认证，后续低成本校验

如果每次请求都向 Apple 或 Google 查询，不仅延迟高，还会迅速耗尽配额。本库采用**一次认证**机制，随后向设备签发短期**令牌**，并要求每次请求附带**签名**。

### 第 1 步：认证一次

应用向你的服务端获取质询并完成新密钥认证，流程如上图所示。服务端保存该设备的公钥（即**密钥记录**），并返回一枚**令牌**：默认有效期为 1 小时的签名 JWT。

### 第 2 步：使用签名刷新

令牌过期后，应用无需重新认证，只需使用设备密钥对新的质询签名（`ios/assert` 或 `android/assert`）即可换取新令牌，全程无需调用 Apple 或 Google。每隔数周（`reattestAfterSeconds`）或当你的安全策略变更时，服务端才会要求设备重新执行完整认证。

### 第 3 步：每个 API 请求都经过签名

如果仅凭令牌即可放行，令牌就会沦为不记名凭证：一旦被复制就能在其他地方使用。因此，每个请求还必须携带一份**证明（proof）**：由设备密钥针对当前请求本身生成的签名。

```mermaid
sequenceDiagram
    participant App as 你的应用
    participant API as 你的后端
    App->>App: 对 host、method、path、时间、nonce、<br/>请求体哈希和 Authorization 请求头签名
    App->>API: 请求 + X-App-Check (令牌) + X-App-Check-Proof
    API->>API: 1. 校验令牌签名（无需访问存储）
    API->>API: 2. 用令牌中的公钥校验请求证明
    API->>API: 3. 对比实际请求体与已签名的哈希
    API-->>App: 你的 API 响应
```

由于令牌中已包含设备的公钥，校验证明无需查询数据库。在网络中截获的请求无法被篡改（更换路径、请求体或账号都会破坏签名），且证明在约一分钟后即失效。开启 `oneTimeProofs` 后，甚至连在这一分钟内的原样重放也会被拒绝。

```mermaid
stateDiagram-v2
    [*] --> NoKey
    NoKey --> Registered: 认证（Apple / Google / 硬件）
    Registered --> HasToken: 签发令牌
    HasToken --> HasToken: 发起 API 请求，每次均签名
    HasToken --> Registered: 令牌过期，用签名刷新
    Registered --> NoKey: unknown_key 或 reattestation_required
```

## 防护能力一览

| 威胁 | 是否拦截 | 防护方式 |
| --- | --- | --- |
| 脚本和爬虫直接调用你的 API | ✅ | 无认证，无令牌 |
| 被篡改或重打包的应用 | ✅ | 签名身份与你的应用不符 |
| 模拟器、仿真器以及虚拟设备群控 | ✅ | 无法通过认证（自测请使用调试令牌） |
| 重放认证请求或刷新请求 | ✅ | 质询带签名、会过期且仅限使用一次 |
| 从设备复制导出的令牌 | ✅ | 每次请求必须由硬件密钥签名 |
| 截获请求后再次发送或篡改内容 | ✅ | 签名覆盖完整请求；开启 `oneTimeProofs` 可拦截原样重放 |
| 在越狱或已 root 设备上用 Hook 工具驱动你的正版应用 | ⚠️ 部分防护 | 认证证明的是应用和设备，而非运行时完整性。需结合 `caller.deviceId` 限流与业务风控 |
| 使用已泄露且尚未吊销 keybox 的 Android 设备 | ⚠️ 部分防护 | 依赖吊销列表；启用 `requireRemoteProvisioning` 或 `MEETS_STRONG_INTEGRITY` 可彻底封堵 |
| Play Integrity 未开启 `hardwareKey`，在获得一次正常判定后提取密钥 | ⚠️ | 开启 `hardwareKey` |

应用认证大幅提高了滥用成本，但它不能替代身份认证、权限校验与限流机制：请继续保留这些防护，并将 `caller.deviceId` 作为一项额外的风控信号。

## 术语表

| 术语 | 含义 |
| --- | --- |
| 质询（Challenge） | 由服务端生成的随机值，有效期 5 分钟且仅限使用一次，用于证明认证或签名的新鲜性。 |
| 认证（Attestation） | 由 Apple、Google 或设备硬件签名的声明，用于证明密钥、应用和设备的真实性。 |
| 设备密钥（Device key） | 在设备安全硬件中生成的 P-256 密钥，其私钥永不离开设备。 |
| 密钥记录（Key record） | 服务端为每个设备密钥保存的数据，包含公钥及认证确认的属性。 |
| 令牌（Token） | 服务端在认证或刷新后签发的短期 JWT，通过 `X-App-Check` 请求头发送。 |
| 证明（Proof） | 设备密钥针对单次 API 请求生成的签名，通过 `X-App-Check-Proof` 请求头发送。 |
| 调试令牌（Debug token） | 供开发构建在模拟器上直接换取令牌的密钥。严禁在生产环境启用。 |
