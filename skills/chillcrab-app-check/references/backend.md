# Backend reference

## Contents

- Configuration template
- Store
- Exchange routes
- API middleware (by framework)
- Several services: ES256 tokens
- Logging

## Configuration template

Adapt names to the project's conventions. Keep the environment checks explicit.

```ts
import { createAppCheck, type AppCheckConfig } from '@chillcrab/app-check';

const env = process.env;
const production = env.NODE_ENV === 'production';
const list = (value: string | undefined): string[] => (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);

const config: AppCheckConfig = {
  secret: list(env.APP_CHECK_SECRET), // comma-separated to rotate: new secret first
  store, // see "Store"
  ios: env.IOS_TEAM_ID
    ? { teamId: env.IOS_TEAM_ID, bundleId: list(env.IOS_BUNDLE_ID), allowDevelopment: !production }
    : undefined,
  android: env.ANDROID_PACKAGE_NAME
    ? {
        packageName: list(env.ANDROID_PACKAGE_NAME),
        certificateSha256Digests: list(env.ANDROID_CERT_SHA256),
        playIntegrity: {
          responseKeys: {
            decryptionKey: env.PLAY_INTEGRITY_DECRYPTION_KEY!,
            verificationKey: env.PLAY_INTEGRITY_VERIFICATION_KEY!,
          },
          hardwareKey: {},
          ...(production ? {} : { appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'], allowTestResponses: true }),
        },
        // Apps also distributed outside Google Play: replace playIntegrity with keyAttestation: {}
      }
    : undefined,
  proofHosts: env.APP_CHECK_PROOF_HOSTS ? list(env.APP_CHECK_PROOF_HOSTS) : undefined,
  debugTokens: production ? undefined : list(env.APP_CHECK_DEBUG_TOKENS),
  enforce: env.APP_CHECK_ENFORCE !== 'false',
  onEvent: (event) => {
    if (!event.ok) console.warn('[app-check]', event.route, event.code, event.reason, event.enforced === false ? '(log-only)' : '');
    if (event.warning) console.warn('[app-check]', event.route, event.warning);
  },
};

export const appCheck = createAppCheck(config);
```

`googleApi: { serviceAccount: <key file JSON string> }` replaces `responseKeys` to decode through Google (needed for standard Play Integrity requests); set `maxDecodesPerMinute` with it.

## Store

`MemoryStore` is enough for a single process. Otherwise implement `AppCheckStore`; `add` must be atomic.

### Redis (ioredis)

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

Copy `examples/cloudflare/src/store.ts` (D1/SQLite) and its migration `examples/cloudflare/migrations/*.sql`. For PostgreSQL the same shape works: a table `(key text primary key, value text not null, expires_at bigint null)`, reads that skip expired rows, and `add` as one statement:

```sql
INSERT INTO app_check_store (key, value, expires_at) VALUES ($1, $2, $3)
ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
WHERE app_check_store.expires_at IS NOT NULL AND app_check_store.expires_at <= $4
```

`add` returns true when a row was inserted or updated (affected rows > 0). Purge expired rows periodically.

## Exchange routes

- Standard `Request`: `return appCheck.fetch(request, { basePath: '/app-check' })`. Handles method (405), routing (404) and the 64 KiB body limit.
- Otherwise: parse the JSON body (cap it at 64 KiB), answer non-`POST` with 405, then `const { status, headers, body } = await appCheck.handle(routeAfterPrefix, json)` and send `body` as JSON with those headers.

## API middleware (by framework)

### Express

```ts
app.use('/app-check', express.json({ limit: '64kb' }), async (req, res) => {
  if (req.method !== 'POST') return res.status(405).set('allow', 'POST').end();
  const { status, headers, body } = await appCheck.handle(req.path, req.body ?? {});
  res.status(status).set(headers).json(body);
});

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
// Handlers under /api parse req.body (a Buffer) themselves, e.g. JSON.parse(req.body.toString('utf8')).
```

If the project already registers `express.json()` globally, make sure it does not run before this middleware on `/api` routes: once the body is parsed, its exact bytes are gone.

### Hono (Node, Bun, Workers)

```ts
app.all('/app-check/*', (c) => appCheck.fetch(c.req.raw, { basePath: '/app-check' }));

app.use('/api/*', async (c, next) => {
  try {
    const result = await appCheck.checkRequest(c.req.raw); // reads a clone of the body
    c.set('caller', result.verified ? result.caller : null);
  } catch (error) {
    const { status, headers, body } = appCheck.errorResult(error);
    return c.json(body, status as 401, headers);
  }
  await next();
});
```

### Fastify

Register a content-type parser that keeps the raw buffer for API routes (`addContentTypeParser('*', { parseAs: 'buffer' }, (req, body, done) => done(null, body))`), then call `appCheck.check` in an `onRequest`/`preHandler` hook with `request.headers`, `request.method`, `request.url` (path and query as sent) and the buffer.

### node:http

Follow `examples/backend/app.ts`: `handle` for `/app-check/*`, and `check` with `body` as a function that reads the request once, so the body is only read after the signature checks out.

### Cloudflare Workers

Follow `examples/cloudflare`: one service per isolate (`WeakMap<Env, AppCheck>`), D1 as the store, rate limiting bindings, secrets via `wrangler secret put`.

## Several services: ES256 tokens

When other services only verify tokens, sign tokens with ES256 so they hold a public key only:

```ts
// Issuer (serves /app-check/*)
createAppCheck({ secret, store, ios, android, tokenKeys: { privateKey: env.APP_CHECK_TOKEN_KEY } });
// Verify-only service: no secret, no store, no platforms
createAppCheck({ tokenKeys: { publicKeys: [env.APP_CHECK_TOKEN_PUBLIC_KEY] }, proofHosts: ['api.example.com'] });
```

Keys: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve` and `openssl pkey -pubout`. Use the same `proofHosts` on every service.

## Logging

`onEvent(event)` runs after every exchange and API check: `route` (`'request'` for API checks), `ok`, `code`, `reason` (specific, for logs only), `platform`, `appId`, `deviceId`, `enforced`, `warning`. Log failures and alert on `warning`. Keep `exposeErrorDetails` off in production.
