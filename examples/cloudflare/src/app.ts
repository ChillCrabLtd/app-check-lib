// HTTP layer of the Cloudflare example: Hono on Workers.
//
//   *    /app-check/<route>   token exchanges, routed and answered by the library
//   *    /api/...             app check on every request, then the protected API
//
// Rate limits use Workers rate limiting bindings: per IP on the exchanges, per device on the
// API, and per IP for API requests let through unverified in log-only mode.

import { Hono, type Context } from 'hono';
import {
  isAppCheckError,
  type AppCheck,
  type AppCheckHttpResult,
  type RequestCheckResult,
  type VerifiedAppToken,
} from '@chillcrab/app-check';

export interface AppEnv {
  Bindings: Env;
  Variables: {
    /** The outcome of the app check: unverified only in log-only mode (`APP_CHECK_ENFORCE=false`). */
    check: RequestCheckResult;
    /** The verified caller, or null for a request let through unverified. */
    caller: VerifiedAppToken | null;
  };
}

/** The Hono app, given how to get the app check service for an environment. */
export function createApp(appCheckFor: (env: Env) => AppCheck): Hono<AppEnv> {
  const app = new Hono<AppEnv>();

  // challenge, ios/attest, ios/assert, android/..., debug: the library answers them all,
  // with 404 or 405 for anything else, so no route list is repeated here.
  app.all('/app-check/*', async (c) => {
    if (!(await allowed(c.env.EXCHANGE_LIMITER, `ip:${clientIp(c)}`))) return rateLimited();
    return appCheckFor(c.env).fetch(c.req.raw, { basePath: '/app-check' });
  });

  app.use('/api/*', async (c, next) => {
    // Before anything reads the body: the proof signs it, and `checkRequest` reads a copy.
    // When enforcing (the default), a failed check throws, answered by `onError` below.
    const check = await appCheckFor(c.env).checkRequest(c.req.raw);
    const caller = check.verified ? check.caller : null;
    if (!(await allowed(c.env.API_LIMITER, caller ? caller.deviceId : `ip:${clientIp(c)}`))) return rateLimited();
    c.set('check', check);
    c.set('caller', caller);
    await next();
  });

  app.get('/api/hello', (c) => {
    const caller = c.var.caller;
    if (!caller) return c.json({ hello: null, verified: false });
    return c.json({ hello: caller.platform, app: caller.appId, device: caller.deviceId, debug: caller.debug, verified: true });
  });

  app.post('/api/orders', async (c) => {
    const order: unknown = await c.req.json().catch(() => undefined);
    if (order === undefined) return c.json({ error: { code: 'invalid_request', message: 'body is not valid JSON' } }, 400);
    // A request let through unverified (log-only mode) is served as it was before app check.
    return c.json({ device: c.var.caller?.deviceId ?? null, order }, 201);
  });

  // A route that grants something answers verified callers only, also in log-only mode.
  // Who may claim what is still the account's business: one reward per account, not per device.
  app.post('/api/rewards/claim', (c) => {
    const check = c.var.check;
    if (!check.verified) return respond(appCheckFor(c.env).errorResult(check.error));
    return c.json({ claimed: true, device: check.caller.deviceId });
  });

  app.notFound(() => Response.json({ error: { code: 'not_found', message: 'Not found.' } }, { status: 404 }));

  app.onError((error, c) => {
    let result: AppCheckHttpResult;
    try {
      result = appCheckFor(c.env).errorResult(error);
    } catch (invalid) {
      // The configuration itself is invalid (wrangler.jsonc vars or secrets): logged, not sent.
      console.error({ message: 'app-check configuration', error: String(invalid) });
      result = { status: 500, headers: {}, body: { error: { code: 'misconfigured', message: 'The server is misconfigured.' } } };
    }
    // App check failures are already logged through `onEvent`; anything else is a bug.
    if (!isAppCheckError(error)) console.error({ message: 'unhandled error', error: String(error) });
    return respond(result);
  });

  return app;
}

function respond(result: AppCheckHttpResult): Response {
  return Response.json(result.body, { status: result.status, headers: result.headers });
}

/** Set by Cloudflare on every request that reaches the Worker. */
function clientIp(c: Context<AppEnv>): string {
  return c.req.header('cf-connecting-ip') ?? 'unknown';
}

async function allowed(limiter: RateLimit, key: string): Promise<boolean> {
  return (await limiter.limit({ key })).success;
}

function rateLimited(): Response {
  return Response.json(
    { error: { code: 'rate_limited', message: 'Too many requests. Retry later.' } },
    { status: 429, headers: { 'retry-after': '60' } },
  );
}
