# Backend

The backend has three jobs: create the service once, serve the **exchange routes** the app uses to get tokens, and **check every API request** before your handlers run.

Every option, with its default, is documented in [`src/config.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/src/config.ts). This page covers the ones you need and the decisions behind them.

## Create the service

```ts
import { createAppCheck } from '@chillcrab/app-check';

export const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!,
  store, // see below
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: [process.env.ANDROID_CERT_SHA256!],
    playIntegrity: {
      responseKeys: {
        decryptionKey: process.env.PLAY_INTEGRITY_DECRYPTION_KEY!,
        verificationKey: process.env.PLAY_INTEGRITY_VERIFICATION_KEY!,
      },
      hardwareKey: {},
    },
    // or, instead of playIntegrity: keyAttestation: {}
  },
  proofHosts: ['api.example.com'],
  onEvent: (event) => {
    if (!event.ok) console.warn('[app-check]', event.route, event.code, event.reason);
    if (event.warning) console.warn('[app-check]', event.route, event.warning);
  },
});
```

Create it **once** per process (or per Worker isolate) and reuse it: it caches imported keys and the Android revocation list.

`createAppCheck` validates the whole configuration up front and throws an `AppCheckError` with code `misconfigured` when something is wrong: a short secret, a boolean option given as the string `"false"`, an unknown verdict name, both Android flows at once, and so on. A misconfiguration fails at startup, not on the first user.

### The secret

`secret` signs challenges, and tokens too unless you use [`tokenKeys`](#several-services-es256-tokens). It must be at least 32 characters, random, and **different in every environment**:

```bash
openssl rand -base64 48
```

To rotate it, pass a list with the new secret first and keep the old one until its tokens and challenges have expired (one hour with the defaults):

```ts
secret: [process.env.APP_CHECK_SECRET_NEW!, process.env.APP_CHECK_SECRET_OLD!],
```

### iOS and Android sections

Configure the platforms you ship. The details, and where each value comes from, are on the [iOS](./ios) and [Android](./android) pages.

| Option | Where it comes from |
| --- | --- |
| `ios.teamId` | Apple Developer → Membership: the 10-character App ID prefix |
| `ios.bundleId` | Your app's bundle ID; a list for several apps |
| `android.packageName` | Your app's package name; a list for several apps |
| `android.certificateSha256Digests` | Play Console → App integrity → App signing: SHA-256 of the **app signing key** (hex with colons is fine) |
| `android.playIntegrity.responseKeys` | Play Console → App integrity → Play Integrity API → Response encryption |
| `android.playIntegrity.googleApi` | A service account of the Google Cloud project linked in Play Console |

## The store

The store keeps device key records, used challenges and, with `oneTimeProofs`, used request nonces. Verifying a token never touches it.

- **`MemoryStore`** works for one process: tests, local development, a single small server.
- **Several instances** (containers, serverless, a load balancer) must share one store. Implement the `AppCheckStore` interface over Redis, SQL or a key-value service.

```ts
interface AppCheckStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void>;
  delete(key: string): Promise<void>;
  /** Store only if absent or expired, atomically; say whether it did. */
  add?(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean>;
}
```

::: warning `add` must be atomic
With `ios` or `android` configured, the store **must** implement `add` (unless you turn `oneTimeChallenges` off). It is what guarantees that a challenge is used once even when two requests carrying it arrive at the same moment on two servers. Implement it with a single atomic operation, like Redis `SET key value NX EX ttl` or SQL `INSERT … ON CONFLICT`, never as a `get` followed by a `put`.
:::

### Redis

```ts
import { Redis } from 'ioredis';
import type { AppCheckStore } from '@chillcrab/app-check';

export class RedisStore implements AppCheckStore {
  constructor(
    private readonly redis: Redis,
    private readonly prefix = 'app-check:',
  ) {}

  async get(key: string): Promise<string | null> {
    return this.redis.get(this.prefix + key);
  }

  async put(key: string, value: string, options?: { ttlSeconds?: number }): Promise<void> {
    if (options?.ttlSeconds !== undefined) await this.redis.set(this.prefix + key, value, 'EX', options.ttlSeconds);
    else await this.redis.set(this.prefix + key, value);
  }

  async delete(key: string): Promise<void> {
    await this.redis.del(this.prefix + key);
  }

  async add(key: string, value: string, options?: { ttlSeconds?: number }): Promise<boolean> {
    const result =
      options?.ttlSeconds !== undefined
        ? await this.redis.set(this.prefix + key, value, 'EX', options.ttlSeconds, 'NX')
        : await this.redis.set(this.prefix + key, value, 'NX');
    return result === 'OK';
  }
}
```

### SQL

One table with `key`, `value` and an expiry time is enough. The [Cloudflare D1 store](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/cloudflare/src/store.ts) is a complete SQL implementation; its `add` is a single conditional upsert that takes over a row only once it has expired:

```sql
INSERT INTO app_check_store (key, value, expires_at) VALUES (?1, ?2, ?3)
  ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
  WHERE app_check_store.expires_at IS NOT NULL AND app_check_store.expires_at <= ?4
```

Delete expired rows from time to time (the D1 example does it on a cron trigger).

## Mount the exchange routes

The app talks to seven routes, all `POST` with a JSON body. You do not route them yourself: the library does.

| Route | Used for |
| --- | --- |
| `challenge` | A fresh challenge before every attestation or refresh |
| `ios/attest`, `ios/assert` | App Attest: register a key, then refresh tokens |
| `android/play-integrity` or `android/key-attestation` | Register an Android key (one flow, as configured) |
| `android/assert` | Refresh an Android token |
| `debug` | Development builds that cannot attest ([debug tokens](./testing#debug-tokens)) |

Two ways to serve them:

::: code-group

```ts [Any framework: handle]
// route: the part after your prefix, e.g. "ios/attest"; body: the parsed JSON object
const result = await appCheck.handle(route, body);
// result: { status, headers, body } — send it as JSON
```

```ts [Request / Response: fetch]
// Standard Request in, standard Response out (Hono, Workers, Bun, Deno, Next.js route handlers…)
const response = await appCheck.fetch(request, { basePath: '/app-check' });
```

:::

`fetch` also answers `405` for other methods, `404` for unknown routes, and refuses bodies over 64 KiB. With `handle`, limit the body size yourself (64 KiB is plenty) and answer non-`POST` requests with `405`.

Put a **per-IP rate limit** in front of these routes: they are reachable before anything is proven.

## Check API requests

Every protected request carries two headers, added by the client:

- `X-App-Check`: the token,
- `X-App-Check-Proof`: a signature by the device key over this request (host, method, path with query, time, a nonce, the body's SHA-256 and the `Authorization` header).

Check them in a middleware, **before** anything reads or parses the body.

::: code-group

```ts [check (node-style)]
const result = await appCheck.check({
  token: header('x-app-check'),
  proof: header('x-app-check-proof'),
  host: header('host'), // not needed with proofHosts
  method: request.method,
  path: pathAndQuery, // exactly as requested, e.g. /api/orders?page=2
  authorization: header('authorization'), // signed too: null when absent
  body: () => readBody(request), // bytes, null, a function, or 'unchecked'
});
```

```ts [checkRequest (Request)]
const result = await appCheck.checkRequest(request); // reads a clone of the body
```

:::

When the check fails, it **throws** an `AppCheckError` (unless you are in [log-only mode](./production#roll-out-in-log-only-mode)). Turn it into a response with `appCheck.errorResult(error)`, which gives `{ status, headers, body }` with a 401 and a code such as `token_expired` or `proof_invalid`. Clients use the code to refresh and retry.

When it passes, `result.caller` tells you who is calling:

```ts
interface VerifiedAppToken {
  platform: 'ios' | 'android';
  appId: string; // "<teamId>.<bundleId>" on iOS, the package name on Android
  deviceId: string; // stable per install: "ios:…" / "android:…" ("debug:…" for debug tokens)
  development: boolean; // App Attest development environment
  debug: boolean; // issued for a debug token
  // …and proofKey, issuedAt, expiresAt
}
```

Use `caller.deviceId` for rate limits and abuse signals. It is not a user identity: keep your own authentication, and remember that a reinstall gets a new `deviceId`.

### The body

The proof signs the SHA-256 of the body, so the check must see the exact bytes that arrived.

| `body` value | When |
| --- | --- |
| `Uint8Array` / `Buffer` | You already have the raw bytes |
| `null` | The request has no body |
| `() => Promise<Uint8Array>` | Read it lazily: only once the signature checks out (saves reading bodies from unauthenticated callers) |
| `'unchecked'` | Streamed uploads: the proof's signature is checked, and you hash the stream yourself and compare it with the digest in the proof header |

`checkRequest` reads a clone, up to 8 MiB (`maxBodyBytes`), so your handler can still read the body afterwards.

### `Authorization` is signed

The proof covers the `Authorization` header, so a captured request cannot be sent again with another user's credentials. Keep user credentials in `Authorization` (or in the path, query or body, which are signed too). Credentials in cookies or other headers are **not** bound to the proof.

### Behind a proxy: `proofHosts`

The proof signs the host the app sent the request to. If a proxy, load balancer or CDN rewrites the `Host` header, or if requests for other host names could reach this service, list your public host names:

```ts
proofHosts: ['api.example.com'], // with the port unless it is 80 or 443
```

The proof must then be signed for one of them, whatever `Host` says. Set it in production.

## Framework recipes

::: code-group

```ts [Express]
import express from 'express';

const app = express();

// Exchanges: parsed JSON, small bodies only.
app.use('/app-check', express.json({ limit: '64kb' }), async (req, res) => {
  if (req.method !== 'POST') return res.status(405).set('allow', 'POST').end();
  const { status, headers, body } = await appCheck.handle(req.path, req.body ?? {});
  res.status(status).set(headers).json(body);
});

// API: the raw bytes, which the proof signs. Handlers parse req.body themselves.
app.use('/api', express.raw({ type: () => true, limit: '1mb' }), async (req, res, next) => {
  try {
    const result = await appCheck.check({
      token: req.get('x-app-check'),
      proof: req.get('x-app-check-proof'),
      host: req.get('host'),
      method: req.method,
      path: req.originalUrl,
      authorization: req.get('authorization'),
      body: Buffer.isBuffer(req.body) ? req.body : null,
    });
    res.locals.caller = result.verified ? result.caller : null;
    next();
  } catch (error) {
    const { status, headers, body } = appCheck.errorResult(error);
    res.status(status).set(headers).json(body);
  }
});
```

```ts [Hono (Node, Bun, Workers)]
import { Hono } from 'hono';

const app = new Hono();

app.all('/app-check/*', (c) => appCheck.fetch(c.req.raw, { basePath: '/app-check' }));

app.use('/api/*', async (c, next) => {
  try {
    const result = await appCheck.checkRequest(c.req.raw); // before anything reads the body
    c.set('caller', result.verified ? result.caller : null);
  } catch (error) {
    const { status, headers, body } = appCheck.errorResult(error);
    return c.json(body, status as 401, headers);
  }
  await next();
});
```

```ts [node:http]
// See examples/backend/app.ts for the complete file:
// handle() for /app-check/*, check() with a lazy body reader for /api/*.
```

:::

Complete, runnable versions:

- [examples/backend](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend): plain `node:http`, no framework.
- [examples/cloudflare](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/cloudflare): Hono on Cloudflare Workers, with D1 as the store, rate limiting bindings and a cron purge.

## Several services: ES256 tokens

By default tokens are HS256: every service that verifies them holds `secret`, and so could also issue them. When other services only need to **verify** tokens, sign them with an ES256 key pair instead:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out token-key.pem
openssl pkey -in token-key.pem -pubout -out token-key.pub.pem
```

```ts
// The service that serves the exchange routes (holds the private key):
createAppCheck({ secret, store, ios, android, tokenKeys: { privateKey: process.env.APP_CHECK_TOKEN_KEY! } });

// A service that only verifies tokens and proofs (no secret, no store, no platforms):
createAppCheck({ tokenKeys: { publicKeys: [process.env.APP_CHECK_TOKEN_PUBLIC_KEY!] }, proofHosts: ['api.example.com'] });
```

Set the same `proofHosts` on every service, so a proof signed for one host cannot be replayed against another.

## Logging and monitoring

`onEvent` is called after every exchange and every `check`/`checkRequest`:

| Field | Meaning |
| --- | --- |
| `route` | The exchange route, or `'request'` for an API check |
| `ok` | Passed or failed |
| `code`, `reason` | On failure: the error code, and the specific reason (for your logs only) |
| `platform`, `appId`, `deviceId` | Who, when known |
| `enforced` | API checks: false in log-only mode |
| `warning` | Something to alert on although it worked, such as a stale Android revocation list |

Without `onEvent`, the library still logs server errors and warnings to the console. Error responses carry only a generic message, never the reason, unless you set `exposeErrorDetails` (development only).
