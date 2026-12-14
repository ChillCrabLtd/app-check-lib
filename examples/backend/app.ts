// HTTP layer of the example backend: plain `node:http`, no framework.
//
//   POST /app-check/<route>  token exchanges (challenge, ios/attest, ios/assert,
//                            android/play-integrity, android/key-attestation, android/assert, debug)
//   *    /api/...            requires a valid token and a request proof (unless log-only)
//
// The same three calls work in any framework: `handle(route, json)` for the exchanges,
// `check` for the API, `errorResult(error)` to answer failures.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { AppCheckError, type AppCheck, type AppCheckHttpResult, type VerifiedAppToken } from '@chillcrab/app-check';

const EXCHANGE_PREFIX = '/app-check/';
const MAX_EXCHANGE_BODY_BYTES = 64 * 1024;
const MAX_API_BODY_BYTES = 1024 * 1024;

export function createAppServer(appCheck: AppCheck): Server {
  return createServer((request, response) => {
    route(appCheck, request, response).catch((error: unknown) => send(response, appCheck.errorResult(error)));
  });
}

async function route(appCheck: AppCheck, request: IncomingMessage, response: ServerResponse): Promise<void> {
  // Read the way `verifyRequest` and the clients read it: `.` and `..` segments resolved,
  // and an empty query (a bare `?`) left out. The target is appended to an origin, not
  // resolved against one, so `//host/path` stays a path and never names another host.
  const target = request.url ?? '/';
  const url = target.startsWith('/') ? URL.parse(`http://localhost${target}`) : null;
  if (!url) return send(response, appCheck.errorResult(new AppCheckError('invalid_request', 'request target is not a path')));
  const { pathname } = url;

  if (pathname.startsWith(EXCHANGE_PREFIX)) {
    if (request.method !== 'POST') {
      const result = appCheck.errorResult(new AppCheckError('method_not_allowed'));
      return send(response, { ...result, headers: { ...result.headers, allow: 'POST' } });
    }
    const raw = await readBody(request, MAX_EXCHANGE_BODY_BYTES);
    let body: unknown;
    try {
      body = raw.length === 0 ? {} : JSON.parse(raw.toString('utf8'));
    } catch {
      return send(response, appCheck.errorResult(new AppCheckError('invalid_request', 'body is not valid JSON')));
    }
    return send(response, await appCheck.handle(pathname.slice(EXCHANGE_PREFIX.length), body));
  }

  if (pathname.startsWith('/api/')) {
    // Read at most once: by the check, when it gets that far, or below.
    let reading: Promise<Buffer> | undefined;
    const readOnce = () => (reading ??= readBody(request, MAX_API_BODY_BYTES));
    let caller: VerifiedAppToken | null;
    let body: Buffer;
    try {
      // The token first: one signature check, and nothing is read for callers without one.
      const result = await appCheck.check({
        token: header(request, 'x-app-check'),
        proof: header(request, 'x-app-check-proof'),
        // The host the client sent the request to. Not used when `proofHosts` is set, which
        // is how to run behind a proxy that rewrites Host.
        host: header(request, 'host'),
        method: request.method ?? 'GET',
        path: pathname + url.search,
        // Signed too, so a captured request cannot be sent with another account's credentials.
        authorization: header(request, 'authorization'),
        // Read only once the signature checks out, then compared with the signed digest.
        body: readOnce,
      });
      // When enforcing (the default), a failed check was thrown. In log-only mode
      // (APP_CHECK_ENFORCE=false) it comes back unverified and the request goes on, with no caller.
      caller = result.verified ? result.caller : null;
      // Debug tokens carry no proof, and a failed check may stop before the body.
      body = await readOnce();
    } catch (error) {
      return send(response, appCheck.errorResult(error));
    }
    return api(caller, request.method ?? 'GET', pathname, body, response);
  }

  send(response, { status: 404, headers: {}, body: { error: { code: 'not_found', message: 'Not found.' } } });
}

/**
 * The protected API. `caller` says which app and device the request comes from: null only in
 * log-only mode, for a request that failed its checks and is served as it was before app check.
 * A route that grants something should then refuse it, or call `check` with `{ enforce: true }`.
 */
function api(caller: VerifiedAppToken | null, method: string, pathname: string, body: Buffer, response: ServerResponse): void {
  if (method === 'GET' && pathname === '/api/hello') {
    if (!caller) return json(response, 200, { hello: null, verified: false });
    return json(response, 200, { hello: caller.platform, app: caller.appId, device: caller.deviceId, debug: caller.debug, verified: true });
  }
  if (method === 'POST' && pathname === '/api/orders') {
    let order: unknown;
    try {
      order = JSON.parse(body.toString('utf8'));
    } catch {
      return json(response, 400, { error: { code: 'invalid_request', message: 'body is not valid JSON' } });
    }
    // Rate limits, abuse reports and the like key on `caller.deviceId`. An unverified request
    // has no device to key on: limit it by IP or account instead.
    return json(response, 201, { device: caller?.deviceId ?? null, order });
  }
  json(response, 404, { error: { code: 'not_found', message: 'Not found.' } });
}

function header(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

/** Reads the body, refusing with 413 once it is known to exceed `limit`. */
function readBody(request: IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const tooLarge = () => new AppCheckError('payload_too_large', 'request body is too large');
    if (Number(request.headers['content-length']) > limit) {
      request.resume(); // drain, so the 413 can still be sent on this connection
      return reject(tooLarge());
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let failed = false;
    request.on('data', (chunk: Buffer) => {
      if (failed) return;
      total += chunk.length;
      if (total > limit) {
        failed = true;
        chunks.length = 0;
        return reject(tooLarge());
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      if (!failed) resolve(Buffer.concat(chunks));
    });
    request.on('error', reject);
  });
}

function send(response: ServerResponse, result: AppCheckHttpResult): void {
  json(response, result.status, result.body, result.headers);
}

function json(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  response.writeHead(status, { ...headers, 'content-type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(body));
}
