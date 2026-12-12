---
title: 開発とテスト
description: "開発専用サーバーの構成方法、シミュレータ・エミュレータ・CI向けのデバッグトークンの使い方、よくあるエラーのトラブルシューティングを解説します。"
---

本番環境の検証は意図的に厳格になっています。Xcodeから実行したビルド、サイドロードしたAPK、シミュレータ、エミュレータはすべて拒否されます。本番設定は決して緩めず、設定を緩和した**別の開発サーバー**を用意してください。

## ビルドごとの必要設定

| ビルド | iOS | Android |
| --- | --- | --- |
| シミュレータ、エミュレータ、CI | デバッグトークン | デバッグトークン |
| 実機へXcodeから実行 | `ios.allowDevelopment: true` | 対象外 |
| 実機へのデバッグビルド（Android Studio） | 対象外 | `certificateSha256Digests` にデバッグキーストアのSHA-256を追加。Play Integrityではさらに `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Play Consoleのテストレスポンス | 対象外 | `playIntegrity.allowTestResponses: true` |
| TestFlight、Google Play内部テスト | 本番設定 | 本番設定（Play Consoleのアプリ署名鍵） |

サンプル実装にならった開発サーバーの構成例：

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // 本番環境とは別のシークレット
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
  exposeErrorDetails: development, // エラーレスポンスに具体的な理由を含める
});
```

## デバッグトークン

デバッグトークンは、アテステーションを行わずにトークンと交換できるシークレット（32文字以上、UUIDなどで十分）です。これを知っている人は誰でも通過できるため、次のルールを守ってください。

- `debugTokens` は**開発サーバーのみ**に設定する
- 個別に失効できるよう、開発者ごと・CIジョブごとに別のトークンを割り当てる
- リリースビルドには絶対に組み込まない（iOSは `#if DEBUG`、Androidは `BuildConfig.DEBUG`）

```bash
uuidgen   # 開発者またはCIジョブごとに1つ生成
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

デバッグトークンで発行されたトークンには `debug: true` が付与され、リクエストプルーフは不要になります。`debugTokens` が設定されていないサーバーでは、同じシークレットを共有していてもこれらのトークンは拒否され、`debug` ルートは `404` を返します。

## プロトコルを手動で試す

デバッグトークンを使えば、`curl` でバックエンドを直接呼び出せます。

```bash
# 1. デバッグトークンをapp checkトークンと交換する
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<debugTokensのいずれか>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. 取得したトークンでAPIを呼び出す（デバッグトークンはプルーフ不要）
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## バックエンドの自動テスト

自動テストで有効な呼び出し元を作る最も簡単な方法はデバッグトークンを使うことです。`MemoryStore` もサービス本体（`now` オプション）も時計関数を受け取れるため、実際に待たずに有効期限切れをテストできます。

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
clock += 3601 * 1000; // これでトークンが期限切れになる
```

## トラブルシューティング

開発サーバーで `exposeErrorDetails` を有効にするか、`onEvent` で `event.reason` をログ出力してください。どのチェックで失敗したかがそのまま出力されます。各コードの意味とクライアントの対処法は[エラーコード](/app-check-lib/ja/reference/errors/)ページを参照してください。

| 症状 | 主な原因 |
| --- | --- |
| iOS `attestation_rejected`、`"development-environment keys are not accepted"` | `allowDevelopment` が無効なサーバーに対してXcodeからのビルドで接続している |
| iOS `attestation_rejected`、`"attestation is for a different app"` | `teamId` または `bundleId` の指定誤り |
| Android `"app signing certificate is not accepted"` | アプリ署名鍵ではなく、アップロード鍵やデバッグ鍵のSHA-256を指定している |
| Android `"app recognition verdict UNRECOGNIZED_VERSION is not accepted"` | サイドロードしたビルド。開発サーバーで `'UNRECOGNIZED_VERSION'` を追加する |
| Android `"verdict is a Play Console test response"` | 開発サーバーでのみ `allowTestResponses` を有効にする |
| Android `"verified boot state is unverified"` / `"bootloader is unlocked"` | ブートローダーがアンロックされたテスト端末。ロックされた端末かデバッグトークンを使う |
| `proof_invalid`、`"proof signature is invalid"` | ホスト名の不一致（`proofHosts` を設定）、パスやクエリの書き換え、または署名後の `Authorization` ヘッダー変更 |
| `proof_invalid`、`"request body does not match the signed digest"` | 検証前にミドルウェア等がボディをパースして再シリアライズしている |
| `proof_invalid`、`"proof timestamp is outside the accepted window"` | デバイス時刻が大きくずれており、その後トークン更新が行われていない（更新時にクライアントが再同期します） |
| 起動時に `misconfigured` | エラーメッセージを確認してください。該当するオプション名が記載されています |
