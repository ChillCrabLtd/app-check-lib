---
title: Getting started
description: Get a working @chillcrab/app-check backend running in a few minutes and see the shape of a full integration.
---

This page gets a working backend running in a few minutes and shows the shape of a full integration. The pages after it go through each part in detail.

## What you need

- **Node.js 26.14.0 or later**, or **Cloudflare Workers**. The library has no runtime dependencies.
- For iOS: an Apple Developer account and the **App Attest** capability on your App ID.
- For Android: the app's **package name** and the SHA-256 of its **app signing key** (Play Console → Test and release → App integrity → App signing). For Play Integrity, the API turned on in Play Console.

## Install

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // or require(...)
```

## The integration at a glance

```mermaid
flowchart TB
    subgraph App["Your app (iOS / Android)"]
        Client["AppCheckClient<br/>(reference client, copied into the app)"]
    end
    subgraph Backend["Your backend"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["Middleware on API routes<br/>appCheck.check / checkRequest"]
        API["Your API handlers<br/>(caller.deviceId, caller.platform)"]
        Store[("Store<br/>device keys, used challenges")]
    end
    Client -- "challenge, attest, refresh" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

There are four pieces to put in place:

1. **Configure** the service once with `createAppCheck(...)`: your secret, a store, and the `ios` and `android` sections. [Backend →](/app-check-lib/guide/backend/)
2. **Mount the exchange routes** under `/app-check/`: the app gets challenges and tokens there. One call handles all of them.
3. **Check every API request** in a middleware, before your handlers run. On success you get the verified `caller`.
4. **Add the client** to your apps. The repository has reference clients for [iOS](/app-check-lib/guide/ios/) (Swift) and [Android](/app-check-lib/guide/android/) (Kotlin) to copy into the app.

## Minimal backend

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // random, at least 32 characters
  store: new MemoryStore(), // one process only; see "Backend" for Redis or SQL
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // app signing key, from Play Console
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // recommended: the device key must live in secure hardware
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // Unbounded and read up front to stay short: the backend example caps sizes
    // and reads the body only once the proof's signature checks out.
    const body = Buffer.concat(await req.toArray());

    // 1. Exchanges: challenge, ios/attest, ios/assert, android/..., debug.
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. Everything else: a valid token and a request proof are required.
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // only in log-only mode; see "Going to production"
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // 4xx/5xx with { error: { code, message } }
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

The [backend example](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend) is the production-shaped version of this file, and the [Backend](/app-check-lib/guide/backend/) page shows Express, Hono and Cloudflare Workers.

## Run the example backend

The repository includes a complete backend you can run locally:

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && bun install
cp examples/backend/.env.example examples/backend/.env   # then fill it in
bun run example:backend
```

It serves the exchange routes under `/app-check/` and a small protected API under `/api/`. Point the reference iOS or Android client at it, or use a [debug token](/app-check-lib/guide/testing/#debug-tokens) from a simulator.

## Next steps

| You want to… | Read |
| --- | --- |
| Understand the moving parts first | [How it works](/app-check-lib/guide/how-it-works/) |
| Set up the server properly (store, frameworks, multiple instances) | [Backend](/app-check-lib/guide/backend/) |
| Add App Attest to the iOS app | [iOS app](/app-check-lib/guide/ios/) |
| Choose and set up Play Integrity or key attestation | [Android app](/app-check-lib/guide/android/) |
| Test on simulators, emulators and debug builds | [Development and testing](/app-check-lib/guide/testing/) |
| Roll out without breaking old app versions | [Going to production](/app-check-lib/guide/production/) |
| Write a client in another language (Flutter, React Native…) | [HTTP protocol](/app-check-lib/reference/http-api/) |
| Let an AI coding agent do the integration | [Skill for AI agents](/app-check-lib/guide/ai-agents/) |
