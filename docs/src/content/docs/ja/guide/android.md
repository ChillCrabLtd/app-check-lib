---
title: Androidアプリ
description: "Google Play IntegrityとAndroidキーアテステーションの選び方、サーバー設定、Kotlinリファレンスクライアントの組み込み方法を解説します。"
---

Androidでは、サーバー側で選択した2つの方式のうち**どちらか一方**でアテステーションを行います。リファレンスクライアントである [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) と [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt) は両方に対応しています（`minSdk 24`）。

## 1. フローを選ぶ

```mermaid
flowchart TD
    Q1{"アプリはGoogle Playからのみ<br/>インストールされるか?"}
    Q1 -- "はい" --> Q2{"アプリバイナリとデバイスに対する<br/>Googleの判定が欲しいか?"}
    Q1 -- "いいえ（他ストア、サイドロード、<br/>Google Play非搭載端末）" --> KA["キーアテステーション<br/>android.keyAttestation"]
    Q2 -- "はい" --> PI["Play Integrity + hardwareKey<br/>android.playIntegrity"]
    Q2 -- "いいえ、ハードウェア証明で十分" --> KA
```

| | Play Integrity（`playIntegrity`） | キーアテステーション（`keyAttestation`） |
| --- | --- | --- |
| デバイスにGoogle Playが必要か | はい | いいえ |
| Play配信の完全一致バイナリを検証するか | はい（`PLAY_RECOGNIZED`） | いいえ（パッケージ名と署名証明書のみ） |
| デバイスの判定主体 | Google（`MEETS_DEVICE_INTEGRITY`など） | ハードウェア（ブートローダーロック、Verified Boot） |
| アテステーションあたりの外部通信 | Google Play（`googleApi`利用時はGoogleのAPIも） | なし |
| クォータ | Play Integrityの日次クォータ | なし |

サーバーはどちらか一方のみを受け入れます。後から切り替えた場合、もう一方のフローで登録されていたデバイスは自動的に再アテステーションへ誘導されます。

## 2. アプリ署名証明書

どちらのフローでも、アプリが**あなたの鍵**で署名されていることを検証します。**アプリ署名鍵**のSHA-256を取得してください。Play アプリ署名を使用している場合、アップロード鍵ではなくGoogle管理のアプリ署名鍵の値です。

- Play Console → テストとリリース → アプリの完全性 → **アプリ署名** → アプリ署名鍵証明書 → SHA-256
- デバッグビルドの場合はデバッグキーストアから取得します。

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // コロンあり/なしの16進数、またはbase64
```

## 3a. Play Integrity

### Play Console

1. Play Console → アプリの完全性 → **Play Integrity API** を有効にし、Google Cloudプロジェクトをリンクします。
2. サーバー側でのトークンのデコード方法を選択します。

| | `responseKeys`（開始時に推奨） | `googleApi` |
| --- | --- | --- |
| デコード場所 | 自サーバー（ローカル） | Googleの `decodeIntegrityToken` API |
| 対応リクエスト種別 | Classic（クライアントのデフォルト） | ClassicおよびStandard |
| セットアップ | Play Console → アプリの完全性 → Play Integrity API → レスポンスの暗号化 から**復号鍵**と**検証鍵**をダウンロード | リンク済みCloudプロジェクトのサービスアカウント |
| コスト・制限 | デコード単位のコストなし | デコードごとにクォータ消費。`maxDecodesPerMinute` を設定 |

### サーバー

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // または: googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // 推奨：デバイスキーをセキュアハードウェア内に限定
  },
},
```

| オプション | デフォルト | 備考 |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | サイドロードしたテストビルド向けに `'UNRECOGNIZED_VERSION'` を追加可能（開発サーバーのみ） |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` はより厳格。`MEETS_BASIC_INTEGRITY` はroot化デバイスも通過させる |
| `requireLicensed` | `false` | Google Playからのインストールを必須にする |
| `playProtect` | 未設定 | 例：`['NO_ISSUES', 'NO_DATA']`。Play Protectレスポンスの有効化が必要 |
| `hardwareKey` | 未設定 | `{}` を指定すると鍵のハードウェア証明書チェーンを必須化（クライアント側：`attestKey = true`） |
| `reattestAfterSeconds` | 30日 | 次の判定を取得するまで鍵でトークン更新を続ける期間（判定ごとにクォータを消費） |
| `checkVerdict` | 未設定 | `appAccessRiskVerdict` などの追加ポリシー判定用 |

:::tip[hardwareKeyを有効にする理由]
Play Integrityは判定時点でのアプリとデバイスを証明しますが、アプリが鍵をどこに保管しているかについては言及しません。`hardwareKey` を有効にすると、アプリはセキュアハードウェア由来の証明書チェーンも送信するため、鍵がデバイス外にコピーできないこと、および同じアプリとロック済みブートローダーであることをハードウェア側からも確認できます。
:::

### クライアント

依存関係を追加し、両方のKotlinファイルをアプリにコピー（パッケージ名を変更）してクライアントを作成します。

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // またはそれ以降
```

```kotlin
// Play Integrity（Classicリクエスト、ハードウェア証明書チェーン付き。サーバー側: hardwareKey）
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// Standardリクエスト（サーバー側: googleApi）
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. キーアテステーション

### サーバー

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // デフォルト: TEEまたはStrongBox、ロック済みVerified Boot、失効リスト有効
},
```

| オプション | デフォルト | 備考 |
| --- | --- | --- |
| `bootStates` | `['verified']` | GrapheneOSなどのカスタムOSを許可する場合、`selfSignedBootKeys` と併せて `'self-signed'` を追加 |
| `requireStrongBox` | `false` | StrongBoxセキュアエレメント内の鍵のみ許可（クライアント側：`strongBox = true`） |
| `requireRemoteProvisioning` | `false` | RKPアテステーション鍵のみ許可。流出キーボックス対策になるが古いデバイスは拒否される |
| `minPatchLevel` | 未設定 | 許可する最古のセキュリティパッチレベル（`YYYYMM` 形式） |
| `reattestAfterSeconds` | 30日 | この間隔でデバイスのブート状態を再検証 |
| `revocationList` | Googleの公式リスト | 約1日1回取得してストアにキャッシュ。`false` で無効化（非推奨） |
| `checkAttestation` | 未設定 | 追加ポリシー用。コンテキストから工場出荷時鍵かRKP鍵かを判別可能 |

`requireRemoteProvisioning` を有効にするか判断するには、まず実測してください。`checkAttestation` 内で `context.provisioning` をしばらくログ出力（戻り値は `true`）し、工場出荷時鍵のユーザーがどれくらいいるか確認します。

### クライアント

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

このフローではPlay Integrityの依存関係は不要です（`PlayIntegrity.kt` も不要です）。

## 4. APIリクエストに署名する

クライアントの各メソッドはネットワーク・Keystore・Playの処理でブロックするため、メインスレッドではなくバックグラウンドスレッドやディスパッチャから呼び出してください。OkHttpでは **ネットワークインターセプター** を使うと、OkHttp自身のリトライやリダイレクトを含むすべての試行に署名できます。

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

ネットワークインターセプターが署名する時点で値が揃っているよう、`Authorization` ヘッダーはアプリケーションインターセプターまたは `Authenticator` で設定してください。

エラーコードが `token_` で始まる、または `proof_invalid` の401レスポンスを受け取った場合は、`appCheck.invalidateToken()` を呼び出して1回だけリトライします。

## クライアントが自動で行う処理

- Android Keystore（指定があればStrongBox）内にP-256鍵を生成し、証明書チェーンが必要なフローではチャレンジに紐づけます。
- `hash(challenge + public key)` に対するPlay Integrity判定を要求し、判定をその鍵に固定します。
- サーバーが返した `keyId` を保存し、トークン更新は `android/assert`（署名のみでクォータ消費なし）で行います。`unknown_key` または `reattestation_required` を受け取ると自動で再アテステーションします。
- 一時的な失敗（ネットワーク障害、429、5xx）は短いバックオフ付きでリトライします。

## エミュレータ

エミュレータはどちらのフローも通過できません。デバッグビルドには[デバッグトークン](/app-check-lib/ja/guide/testing/#デバッグトークン)を渡してください。

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```
