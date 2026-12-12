---
title: iOSアプリ
description: "Apple App Attestを有効化し、SwiftリファレンスクライアントをiOSアプリに組み込む手順を解説します。"
---

iOSでは **App Attest** を使用します。リポジトリにはリファレンスクライアント [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift)（1ファイル、iOS 15以降、標準SDKのみ依存）が含まれているため、そのままアプリにコピーして利用できます。

## 1. App Attestを有効にする

1. Apple Developerポータルで対象のApp IDを開き、**App Attest** 機能を有効にします。
2. Xcodeでアプリターゲットに **App Attest** ケーパビリティを追加します。これにより `com.apple.developer.devicecheck.appattest-environment` エンタイトルメントが追加されます。
3. **Team ID**（10文字のApp IDプレフィックス）と **Bundle ID** を控えておきます。

## 2. サーバーを設定する

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // アプリとExtensionなど複数の場合は配列
}
```

| オプション | デフォルト | 変更する場面 |
| --- | --- | --- |
| `allowDevelopment` | `false` | Xcodeから実行するビルド（App Attestのdevelopment環境）向けに、開発サーバーで `true` にする |
| `keyTtlSeconds` | 90日 | この期間使われなかった鍵は破棄され、アプリは新しい鍵をアテステーションし直す |
| `reattestAfterSeconds` | 未設定 | 定期的に再アテステーションを強制したい場合（例：180日） |
| `allowedValidationCategories` | 未設定 | App Store（4）、TestFlight（2）、development（3）、Ad Hoc / Enterprise（5）など特定のビルド種別のみを許可する場合 |
| `checkAttestation` | 未設定 | レシート内のAppleの不正指標など、新規鍵に対する追加ポリシーを実装する場合 |

## 3. クライアントを使用する

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // 署名の前に設定する
request = try await appCheck.authorized(request) // X-App-Check と X-App-Check-Proof を付与
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` は必要に応じてトークンを取得（初回はアテステーション、以降はアサーションによる更新）し、このリクエストに署名します。ボディと `Authorization` ヘッダーはどちらも署名対象のため、呼び出しの**前**に設定してください。

### 401エラーの処理

```swift
// errorCode(from:) は自前で実装します。ボディから { "error": { "code": "…" } } をデコードします。
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // 再度 authorized(_:) を呼び（試行ごとに新しいプルーフを生成）、1回だけリトライする
}
```

`proof_invalid` は、前回の更新以降にデバイスの時計が大きくずれた場合にも発生します。新しいトークンを取得すると時刻が再同期されます。リトライは**1回だけ**にしてください。2回目も失敗する場合は正規の拒否です。

## クライアントが自動で行う処理

```mermaid
flowchart TD
    A["authorized リクエスト"] --> B{"トークンはまだ有効か?"}
    B -- "はい" --> S["鍵でリクエストに署名"]
    B -- "いいえ" --> C{"鍵は登録済みか?"}
    C -- "はい" --> D["ios/assert: チャレンジに署名"]
    C -- "いいえ" --> E["Appleで generateKey + attestKey"]
    E --> F["ios/attest"]
    D -- "unknown_key / reattestation_required" --> E
    D --> S
    F --> S
```

- **同時実行の制御**：並行するリクエスト間でトークン更新を1回に共有し、トークンに紐づいていない鍵でリクエストに署名することが決して起きないようにします。
- **レスポンス欠落への対応**：1つの鍵は1回しかアテステーションできません。`ios/attest` のレスポンスが通信途中で失われた場合、同じアテステーションで再試行し、それでも失敗すればその鍵での更新（`ios/assert`）にフォールバックします。
- **Appleサーバー障害への対応**：`DCError.serverUnavailable` 発生時は新しい鍵を作らず（Appleへの余計な呼び出しを避けるため）、既存の鍵を保持したまま後で再試行します。
- **時刻同期**：プルーフのタイムスタンプには、各トークンレスポンスの `expiresAt - expiresIn` から算出したサーバー時刻を使用します。

## シミュレータとCI

シミュレータではApp Attestを使用できません。デバッグビルドには[デバッグトークン](/app-check-lib/ja/guide/testing/#デバッグトークン)を渡してください。

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

リリースビルドには絶対にデバッグトークンを組み込まないでください。

## ビルド種別と環境

| ビルド | App Attest環境 | サーバー設定 |
| --- | --- | --- |
| Xcodeから実行 | development | `allowDevelopment: true`（開発サーバーのみ） |
| TestFlight | production | 本番設定 |
| App Store | production | 本番設定 |
| シミュレータ | 利用不可 | デバッグトークン |

development環境の鍵から発行されたトークンは、同じシークレットを共有していても `allowDevelopment` が無効なサーバーでは拒否されます。

## ロールアウト

新規鍵の大量生成が短時間に集中するとApple側でスロットルされる可能性があるため、AppleはApp Attestを段階的に導入することを推奨しています。まずは[ログオンリーモード](/app-check-lib/ja/guide/production/#ログオンリーモードでロールアウトする)で開始し、ブロックせずに数日かけてユーザーへ鍵を配布してください。
