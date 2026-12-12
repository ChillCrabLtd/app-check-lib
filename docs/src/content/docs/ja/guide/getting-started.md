---
title: はじめに
description: "@chillcrab/app-checkを使った動作するバックエンドを数分で立ち上げ、統合の全体像を把握します。"
---

このページでは、動作するバックエンドを数分で立ち上げ、統合の全体像を確認します。各パートの詳細は以降のページで解説します。

## 必要なもの

- **Node.js 26.14.0以降**、または **Cloudflare Workers**。ランタイム依存パッケージはありません。
- iOSの場合：Apple Developerアカウントと、App IDで有効にした **App Attest** 機能。
- Androidの場合：アプリの**パッケージ名**と**アプリ署名鍵**のSHA-256（Play Console → テストとリリース → アプリの完全性 → アプリ署名）。Play Integrityを使う場合は、Play ConsoleでAPIを有効にしておきます。

## インストール

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // または require(...)
```

## 統合の全体像

```mermaid
flowchart TB
    subgraph App["アプリ（iOS / Android）"]
        Client["AppCheckClient<br/>（リファレンスクライアントをアプリにコピー）"]
    end
    subgraph Backend["バックエンド"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["APIルートのミドルウェア<br/>appCheck.check / checkRequest"]
        API["APIハンドラー<br/>（caller.deviceId, caller.platform）"]
        Store[("ストア<br/>デバイスキー、使用済みチャレンジ")]
    end
    Client -- "challenge, attest, refresh" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

実装する要素は次の4つです。

1. `createAppCheck(...)` でサービスを1回**設定**する（シークレット、ストア、`ios` と `android` の設定）。[バックエンド →](/app-check-lib/ja/guide/backend/)
2. `/app-check/` 配下に**交換ルートをマウント**する（アプリがここでチャレンジとトークンを取得します。1回の呼び出しですべてのルートを処理できます）。
3. ハンドラー実行前のミドルウェアで**すべてのAPIリクエストを検証**する。成功すると検証済みの `caller` が得られます。
4. アプリに**クライアントを組み込む**。リポジトリにはアプリへコピーして使える [iOS](/app-check-lib/ja/guide/ios/)（Swift）および [Android](/app-check-lib/ja/guide/android/)（Kotlin）のリファレンスクライアントが含まれています。

## 最小構成のバックエンド

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // ランダムな32文字以上
  store: new MemoryStore(), // 単一プロセス専用。RedisやSQLは「バックエンド」を参照
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // Play Consoleのアプリ署名鍵
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // 推奨：デバイスキーをセキュアハードウェア内に限定
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // 簡潔にするためサイズ上限なしで先に読み込んでいます。backend例ではサイズ上限を設け、
    // プルーフの署名が通った後にのみボディを読み込みます。
    const body = Buffer.concat(await req.toArray());

    // 1. 交換ルート: challenge, ios/attest, ios/assert, android/..., debug
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. それ以外: 有効なトークンとリクエストプルーフを要求
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // ログオンリーモード時のみ。詳細は「本番運用に向けて」を参照
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // { error: { code, message } } 形式の4xx/5xx
  }
}).listen(3000);

function parseJson(body: Buffer): unknown {
  try {
    return body.length === 0 ? {} : JSON.parse(body.toString('utf8'));
  } catch {
    throw new AppCheckError('invalid_request', 'body is not valid JSON');
  }
}

function send(res: ServerResponse, result: AppCheckHttpResult): void {
  res.writeHead(result.status, { 'content-type': 'application/json', ...result.headers });
  res.end(JSON.stringify(result.body));
}
```

[バックエンド実装例](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend)には、このファイルを本番想定の形に整えたバージョンがあります。Express、Hono、Cloudflare Workersでの例は[バックエンド](/app-check-lib/ja/guide/backend/)ページを参照してください。

## サンプルバックエンドを実行する

リポジトリにはローカルですぐに動かせる完全なバックエンドが含まれています。

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && npm install
cp examples/backend/.env.example examples/backend/.env   # 内容を入力してください
npm run example:backend
```

`/app-check/` 配下で交換ルートを、`/api/` 配下で保護された小さなAPIを提供します。iOSまたはAndroidのリファレンスクライアントの接続先に向けるか、シミュレータから[デバッグトークン](/app-check-lib/ja/guide/testing/#デバッグトークン)を使って試せます。

## 次のステップ

| やりたいこと | 読むべきページ |
| --- | --- |
| まず全体の仕組みを理解したい | [仕組み](/app-check-lib/ja/guide/how-it-works/) |
| サーバーを本格的に構築したい（ストア、フレームワーク、複数インスタンス） | [バックエンド](/app-check-lib/ja/guide/backend/) |
| iOSアプリにApp Attestを導入したい | [iOSアプリ](/app-check-lib/ja/guide/ios/) |
| Play Integrityとキーアテステーションを選び、設定したい | [Androidアプリ](/app-check-lib/ja/guide/android/) |
| シミュレータ・エミュレータ・デバッグビルドでテストしたい | [開発とテスト](/app-check-lib/ja/guide/testing/) |
| 古いアプリバージョンを壊さずに段階展開したい | [本番運用に向けて](/app-check-lib/ja/guide/production/) |
| 別の言語（Flutter、React Nativeなど）でクライアントを書きたい | [HTTPプロトコル](/app-check-lib/ja/reference/http-api/) |
| AIコーディングエージェントに統合を任せたい | [AIエージェント向けスキル](/app-check-lib/ja/guide/ai-agents/) |
