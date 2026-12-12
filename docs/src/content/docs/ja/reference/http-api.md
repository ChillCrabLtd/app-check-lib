---
title: HTTPプロトコル
description: "他の言語やフレームワークでクライアントを実装するための、交換ルート・トークンレスポンス・リクエストプルーフ署名の通信仕様です。"
---

別の言語やフレームワーク（Flutter、React Native、Kotlin Multiplatformなど）でクライアントを実装する際に参照できる、リファレンスクライアントの通信仕様です。鍵の生成やApp Attest / Play Integrityの呼び出しといったデバイス側の処理はネイティブ実装が必要ですが、それ以外はすべて通常のHTTPSとJSONです。

このページの実行可能な仕様として、リファレンスクライアント（[Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift)、[Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt)）も併せて参照してください。

## 規約

- すべての交換ルートはJSONオブジェクトをボディとする `POST <base>/<route>` です。`<base>` はバックエンドでマウントしたプレフィックスです（例：`https://api.example.com/app-check`）。
- バイナリ値は **base64**（標準またはURL-safe、パディング省略可）でエンコードします。
- 成功時はステータス `200` とJSONボディを返します。失敗時は4xxまたは5xxと `{ "error": { "code": "…", "message": "…" } }` を返します。詳細は[エラーコード](/app-check-lib/ja/reference/errors/)を参照してください。
- チャレンジは**不透明（opaque）な文字列**として扱い、受け取ったそのままを使用します。「チャレンジに対して署名する」と記載されている場合、そのUTF-8バイト列を対象とします。

## トークンレスポンス

トークンを発行するすべてのルートは次の形式を返します。

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| フィールド | 意味 |
| --- | --- |
| `token` | APIリクエストの `X-App-Check` ヘッダーとして送信する |
| `expiresIn` | 有効期限までの秒数。数分前に更新する |
| `expiresAt` | Unix秒。**サーバー時刻 = `expiresAt - expiresIn`**。プルーフのタイムスタンプにこれを使用する |
| `keyId` | Androidアテステーションのみ。以降の `android/assert` で使うデバイスキーの識別子 |

## `challenge`

リクエスト：`{}`。レスポンス：`{ "challenge": "…", "expiresIn": 300 }`。アテステーションや更新のたびに新しく取得してください。各チャレンジは1回限り有効です。

## iOS

### `ios/attest`

```json
{ "keyId": "<generateKeyで取得>", "challenge": "<challenge>", "attestation": "<base64>" }
```

`attestation` は `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))` の結果です。

### `ios/assert`

```json
{ "keyId": "<アテステーション済みのkeyId>", "challenge": "<新しいchallenge>", "assertion": "<base64>" }
```

`assertion` は `generateAssertion(keyId, clientDataHash: SHA256(challenge))` の結果です。`unknown_key` または `reattestation_required` が返された場合は、新しい鍵を生成してアテステーションし直してください。

## Android

### `android/play-integrity`

```json
{
  "challenge": "<challenge>",
  "integrityToken": "<Play Integrityトークン>",
  "publicKey": "<P-256デバイスキーのSubjectPublicKeyInfoのbase64>",
  "signature": "<デバイスキーによるchallengeのECDSA-SHA256署名のbase64>",
  "certificateChain": ["<リーフ先頭のDER base64>", "…"],
  "packageName": "com.example.app"
}
```

- インテグリティトークン要求時のnonce（Classic）またはリクエストハッシュ（Standard）には、パディングなしの
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))` を指定します（`publicKey` はSubjectPublicKeyInfoのバイト列）。ライブラリでは `playIntegrityRequestHash(challenge, publicKey)` としてエクスポートしています。
- `hardwareKey` 有効時は `certificateChain` が必須です。`setAttestationChallenge(challengeのUTF-8)` で鍵を生成し、`KeyStore.getCertificateChain(alias)` を送信します。
- `packageName` は任意です。`googleApi` 利用時にサーバーが複数パッケージを扱う場合に必要になります。
- 署名はDER形式（`java.security.Signature` の出力）または生の `r ‖ s`（64バイト）のどちらも受け付けます。

### `android/key-attestation`

```json
{
  "challenge": "<challenge>",
  "certificateChain": ["<リーフ先頭のDER base64>", "…"],
  "signature": "<デバイスキーによるchallengeのECDSA-SHA256署名のbase64>",
  "packageName": "com.example.app"
}
```

鍵は、`setAttestationChallenge(challengeのUTF-8)` を指定してAndroid Keystore内で生成したEC P-256鍵である必要があります。

### `android/assert`

```json
{ "keyId": "<アテステーションレスポンスのkeyId>", "challenge": "<新しいchallenge>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<サーバーのdebugTokensのいずれか>", "platform": "ios" }
```

サーバーにデバッグトークンが設定されていない場合は `404` を返します。

## APIリクエスト

保護された各リクエストには2つのヘッダーを付与します。

| ヘッダー | 値 |
| --- | --- |
| `X-App-Check` | トークン |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>`（デバッグトークンでは不要） |

| 構成要素 | 値 |
| --- | --- |
| `timestamp` | **サーバー時刻での**Unix秒（サーバー時刻との差が60秒以内） |
| `nonce` | ランダムな16バイトをパディングなしbase64urlにしたもの（16〜64文字を受理） |
| `bodyDigest` | 署名対象となるリクエストボディの生バイト列のSHA-256（ボディなしの場合は0バイトのSHA-256）のbase64またはbase64url |
| `signature` | 後述 |

署名対象メッセージは、以下の各行を末尾改行なしで `\n` で結合したものです。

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

| 行 | ルール |
| --- | --- |
| `host` | 小文字、末尾ドットなし、ポート80または443は省略、IPv6は角括弧で囲む |
| `METHOD` | 大文字 |
| `path and query` | 送信そのまま（例：`/api/orders?page=2`）。クエリが空なら `?` なし |
| `authorizationDigest` | 前後のスペース・タブを除いた `Authorization` ヘッダー値のSHA-256をパディングなしbase64urlにしたもの（ヘッダー不在時は空文字列のSHA-256） |

**署名：**

- **iOS**：`base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`
- **Android**：デバイスキーによる `base64(ECDSA-SHA256(messageのUTF-8))`（DERまたは生の `r ‖ s`）

ライブラリは `createProofMessage` と `proofAuthorizationDigest` をエクスポートしており、[`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) のテストベクター（クライアントのコメントにも再掲）を使って実装を1バイト単位で検証できます。

## クライアント実装チェックリスト

- トークンとそれに紐づく鍵をセットで管理し、トークンと紐づいていない鍵で署名しない。
- `expiresAt` の数分前に更新し、並行リクエスト間では1回の更新処理を共有する。
- `token_*` または `proof_invalid` の `401` を受け取ったら、トークンを破棄して再取得し、リクエストに再署名して**1回だけ**リトライする。
- `unknown_key` または `reattestation_required` を受け取ったら、鍵を破棄して新しい鍵を生成・アテステーションする。
- `invalid_challenge` を受け取ったら、新しいチャレンジを取得する。
- `429`、`503`（`provider_unavailable`）、ネットワークエラー時は `Retry-After` を尊重してバックオフする。
- リトライやリダイレクトを含め、試行のたびに毎回新しく署名する（`oneTimeProofs` 有効時は同じプルーフの再送が拒否されます）。
