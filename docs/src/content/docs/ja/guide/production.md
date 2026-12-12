---
title: 本番運用に向けて
description: "ログオンリーモードを使ったアプリアテステーションの安全な段階展開、本番チェックリスト、監視すべきシグナルを解説します。"
---

既存のAPIに対してアプリアテステーションを導入するのは、一度の切り替えではなく段階的なロールアウトです。クライアント未搭載の古いアプリバージョン、アテステーションできない端末、設定ミスなどは、実際のトラフィックを流して初めて見えてきます。そのために用意されているのが**ログオンリーモード**です。

## ログオンリーモードでロールアウトする

```mermaid
flowchart LR
    A["1. クライアントを組み込んだ<br/>新バージョンをリリース"] --> B["2. サーバー: enforce: false<br/>（ログオンリー）"]
    B --> C["3. onEventを監視し<br/>失敗するバージョンや端末を確認"]
    C --> D["4. 重要なルートから<br/>先に強制適用"]
    D --> E["5. 全体で<br/>enforce: true"]
```

`enforce: false` を設定すると、`check` や `checkRequest` に失敗したリクエストは拒否され**ません**。代わりに `onEvent` へ（`enforced: false` 付きで）報告され、呼び出し元情報のない `{ verified: false }` として処理が続行されます。なお、交換ルートは緩和されないため、アテステーションに失敗したデバイスにはいずれにしてもトークンは発行されません。

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller は信頼できる
} else {
  // app check導入前と同様に通過させるが、特権や報酬は与えない
  // （トークン由来のレート制限IDなども使わない）
}
```

他がログオンリーの間でも、特典付与など重要なルートだけ個別に強制適用できます。

```ts
await appCheck.check(input, { enforce: true }); // 全体設定にかかわらず失敗時にスローする
```

現行アプリバージョンが問題なく通過していることをログで確認できたら、`enforce: true`（デフォルト）に切り替え、クライアント未搭載の古いバージョンには強制アップデートを実施してください。

## 本番チェックリスト

- [ ] `APP_CHECK_SECRET` はランダムな値であり、開発環境と本番環境で別の値になっている。
- [ ] 本番設定に `allowDevelopment`、`debugTokens`、デバッグキーストアのダイジェスト、`UNRECOGNIZED_VERSION`、`allowTestResponses` が含まれていない。
- [ ] `certificateSha256Digests` にPlay Consoleの**アプリ署名鍵**が設定されている。
- [ ] 複数インスタンス間で1つのストアを共有しており、その `add` がアトミックに実装されている。
- [ ] `/app-check/*` にはIP単位、APIには `caller.deviceId` 単位のレート制限が設定されている。
- [ ] `oneTimeProofs`（共有ストアが必要）を有効にするか、非べき等な操作にべき等キーを実装している（未設定の場合、傍受されたリクエストは `proofMaxAgeSeconds` の60秒以内なら再送可能）。
- [ ] トークンを検証するすべてのサービスで、`proofHosts` に公開APIホスト名が列挙されている。
- [ ] `onEvent` で拒否ログを記録し、`warning` をアラート通知している。`exposeErrorDetails` はオフになっている。
- [ ] ログオンリー運用で現行アプリバージョンの通過を確認できたら、`enforce` がオン（デフォルト）になっている。
- [ ] Play Integrityを使うAndroid：`hardwareKey` がオンになっている（クライアント側：`attestKey = true`）。
- [ ] Android：1日あたりのPlay Integrityアテステーション数がクォータ内に収まっている。`googleApi` 利用時は `maxDecodesPerMinute` でデコード上限を設定している。
- [ ] Androidキーアテステーション：失効リストが最新に保たれており、鮮度低下の `warning` でアラートが上がる。

## 監視

ログやメトリクスで以下を監視してください（すべて `onEvent` から取得できます）。

| シグナル | 考えられる原因 |
| --- | --- |
| 片方のプラットフォームで `attestation_rejected` が増加 | 設定変更、新しいOSリリース、または攻撃。`reason` を確認する |
| `unknown_key` / `reattestation_required` の多発 | 鍵の期限切れ（`keyTtlSeconds`、`reattestAfterSeconds`）またはストアのデータ消失 |
| `provider_unavailable` | Apple・Google・失効リストへの到達不能。クライアントは自動でバックオフする |
| `internal_error`、`misconfigured` | サーバー側のバグまたは設定不備 |
| 交換ルートでの `warning` | Android失効リストが数日間更新できていない、などの事象 |
| 同一 `caller.deviceId` からの大量リクエスト | 1台のデバイスによる不正利用。デバイス単位のレート制限で遮断する |

## デバイスを失効させる

デバイスキーレコードは `deviceId` をキーとしてストアに保存されています。これを削除すると、その鍵でのトークン更新を止められます。

```ts
await store.delete(caller.deviceId); // 例: "ios:…" または "android:…"
```

ただし、発行済みのトークンは有効期限が切れるまで（デフォルト1時間）有効なままであり、アプリは新しい鍵をアテステーションして新しい `deviceId` を取得できます。特定の利用者を恒久的に遮断するには、デバイスIDではなく**アカウント**をブロックしてください。

## 知っておくべきデフォルト値

| オプション | デフォルト | 意味 |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | トークンの有効期間（秒） |
| `challengeTtlSeconds` | 300 | チャレンジの有効期間（秒） |
| `proofMaxAgeSeconds` | 60 | プルーフのタイムスタンプとサーバー時刻の許容差（秒） |
| `clockSkewSeconds` | 60 | 証明書やトークンの時刻検証における許容誤差（秒） |
| `oneTimeChallenges` | ストアありで `true` | チャレンジを1回限り有効にする |
| `oneTimeProofs` | `false` | プルーフ有効期間内の完全一致リクエストの再送を拒否する |
| `ios.keyTtlSeconds` | 90日 | 未使用のiOS鍵を破棄するまでの期間 |
| `android.*.reattestAfterSeconds` | 30日 | Android鍵が再アテステーションする間隔 |
