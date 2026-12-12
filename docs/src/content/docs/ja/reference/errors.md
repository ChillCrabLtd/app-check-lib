---
title: エラーコード
description: "すべてのAppCheckErrorコード、HTTPステータスコード、クライアント側で期待される対処方法のリファレンスです。"
---

すべての失敗は `AppCheckError` として表現され、`code`、固定のHTTP `status`、クライアントへ安全に返せる汎用の `publicMessage`、そしてログ用の詳細な `message` を持ちます。`appCheck.errorResult(error)` は任意のエラーをレスポンス形式に変換します。

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

4xxコードはクライアント側で対処すべきエラーです。5xxコードはサーバー側の問題（設定ミス、バグ、外部プロバイダーへの到達不能など）を示します。

## 交換ルート（`/app-check/*`）

| コード | ステータス | 意味 | クライアントの対処 |
| --- | --- | --- | --- |
| `invalid_request` | 400 | 必須フィールドの欠落、形式不正、またはサイズ超過 | クライアント実装を修正。そのままリトライしない |
| `payload_too_large` | 413 | ボディが上限を超過 | クライアント実装を修正 |
| `invalid_challenge` | 400 | チャレンジの期限切れ、使用済み、またはこのサーバー発行でない | 新しいチャレンジを取得して再試行 |
| `attestation_rejected` | 403 | アテステーションが検証に失敗（アプリ、デバイス、環境、ポリシーなど） | ループでリトライしない。具体的な理由はサーバーログを確認 |
| `assertion_rejected` | 403 | トークン更新時の署名が検証に失敗（鍵の不一致、またはiOSアサーションのリプレイ） | 通常はクライアント側のバグ。解消しない場合は新しい鍵をアテステーション |
| `unknown_key` | 401 | サーバーがこの鍵を把握していない（期限切れ、削除済み、未登録） | 鍵を破棄し、新しい鍵をアテステーション |
| `reattestation_required` | 401 | 鍵の再アテステーション時期に達した、またはポリシーが変更された | 鍵を破棄し、新しい鍵をアテステーション |
| `provider_unavailable` | 503 | GoogleのAPIまたはAndroid失効リストに到達できない | `Retry-After` を尊重してバックオフ |
| `platform_not_configured` | 404 | サーバーに `ios`、または `android`、または指定されたAndroidフローが設定されていない | サーバーまたはクライアントの設定を修正 |
| `not_found` | 404 | 未知のルート、またはデバッグトークン未設定サーバーでの `debug` ルート | URLを確認 |
| `method_not_allowed` | 405 | `POST` 以外のメソッド | `POST` を使用 |

## APIリクエスト（`check`、`checkRequest`）

| コード | ステータス | 意味 | クライアントの対処 |
| --- | --- | --- | --- |
| `token_missing` | 401 | `X-App-Check` ヘッダーがない | トークンを取得 |
| `token_invalid` | 401 | 署名不正、発行者不一致、または未許可のデバッグ／developmentトークン | トークンを破棄し、更新して1回リトライ |
| `token_expired` | 401 | トークンの有効期限切れ | 更新して1回リトライ |
| `proof_missing` | 401 | `X-App-Check-Proof` ヘッダーがない | リクエストに署名 |
| `proof_invalid` | 401 | 署名不正、ホスト不一致、ボディ不一致、タイムスタンプ範囲外、またはnonce再利用 | トークンを更新（時刻を再同期）し、再署名して1回リトライ |
| `payload_too_large` | 413 | プルーフ検証用のボディが `maxBodyBytes` を超過 | アップロード用ルートでは `verifyBody: false` を使用 |

## サーバー側コード

| コード | ステータス | 意味 |
| --- | --- | --- |
| `misconfigured` | 500 | 不正な設定により起動時に `createAppCheck` からスロー、または実行時のAPI誤用（`body` なしの `check` 呼び出しなど） |
| `internal_error` | 500 | ストア障害などの予期せぬエラー。元のエラーは `onEvent` の `error` に含まれる |

## 詳細な理由を確認する方法

レスポンスの `message` は意図的に汎用的な内容になっています。詳細な理由を返すと攻撃者が試行を調整する手がかりになるためです。詳細を確認するには次のいずれかを使用します。

- `onEvent` で `event.reason` をログ出力する（常に利用可能）
- **開発サーバー**で `exposeErrorDetails: true` を設定してレスポンスに含める
