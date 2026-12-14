// App check tokens: short-lived JWTs, issued after an attestation or assertion and
// verified on every API request with one signature check.

import { AppCheckError } from './errors';
import type { TokenKeys } from './token-keys';
import { base64UrlDecodeStrict, base64UrlEncode, utf8, utf8Decode } from './util/bytes';

export type Platform = 'ios' | 'android';

/** What a valid app check token proves about the caller. */
export interface VerifiedAppToken {
  platform: Platform;
  /** `<teamId>.<bundleId>` on iOS, the package name on Android. */
  appId: string;
  /**
   * Stable per-install identifier derived from the device key (`ios:<keyId>` / `android:<keyId>`).
   * For debug tokens it identifies the debug secret instead (`debug:<fingerprint>`).
   * The key's record is stored under it: see `AppCheckStore` for revoking a key.
   */
  deviceId: string;
  /**
   * The device key this token is bound to (base64url of the uncompressed P-256 point).
   * Requests can be required to carry a signature by this key; see `verifyProof`.
   * Empty for debug tokens.
   */
  proofKey: string;
  /** True when the token came from an App Attest development-environment key. */
  development: boolean;
  /** True when the token was issued for a debug secret (`debugTokens`) instead of an attestation. */
  debug: boolean;
  /** Unix seconds. */
  issuedAt: number;
  /** Unix seconds. */
  expiresAt: number;
}

/** What an exchange establishes about a caller, before the token's validity window is added. */
export type TokenSubject = Pick<VerifiedAppToken, 'platform' | 'appId' | 'deviceId' | 'proofKey' | 'development'> & {
  debug?: boolean;
};

/** A token's claims, with short names to keep tokens small. */
interface JwtPayload {
  /** The configured issuer. */
  iss: string;
  /** `deviceId`. */
  sub: string;
  plat: Platform;
  /** `appId`. */
  app: string;
  /** Proof-of-possession key, as in RFC 7800's `cnf`. */
  cnf: string;
  /** Set for App Attest development-environment keys. */
  dev?: 1;
  /** Set for debug tokens. */
  dbg?: 1;
  /** Issued at, Unix seconds. */
  iat: number;
  /** Expires at, Unix seconds. */
  exp: number;
}

/**
 * Issued tokens are usually about 500 characters, and stay near 1,200 with the longest
 * issuer and app ID `createAppCheck` accepts; longer input is refused unparsed.
 */
const MAX_TOKEN_LENGTH = 2048;

/** Issues and verifies the JWTs (HS256 or ES256) that stand in for an attestation on every API request. */
export class TokenService {
  constructor(
    private readonly keys: TokenKeys,
    private readonly issuer: string,
    private readonly ttlSeconds: number,
    private readonly clockSkewSeconds: number,
    private readonly acceptDebug: boolean,
    private readonly acceptDevelopment: boolean,
  ) {}

  /** Signs a token for `subject`, valid for the configured lifetime from `nowSeconds`. */
  async issue(subject: TokenSubject, nowSeconds: number): Promise<{ token: string; expiresAt: number }> {
    const expiresAt = nowSeconds + this.ttlSeconds;
    const payload: JwtPayload = {
      iss: this.issuer,
      sub: subject.deviceId,
      plat: subject.platform,
      app: subject.appId,
      cnf: subject.proofKey,
      dev: subject.development ? 1 : undefined,
      dbg: subject.debug ? 1 : undefined,
      iat: nowSeconds,
      exp: expiresAt,
    };
    const signingInput = `${await this.keys.header()}.${base64UrlEncode(utf8(JSON.stringify(payload)))}`;
    const signature = await this.keys.sign(utf8(signingInput));
    return { token: `${signingInput}.${base64UrlEncode(signature)}`, expiresAt };
  }

  /** Pure computation: one signature check, no I/O. */
  async verify(token: string | null | undefined, nowSeconds: number): Promise<VerifiedAppToken> {
    if (!token) throw new AppCheckError('token_missing');
    // Such as the array some frameworks give for a header sent twice.
    if (typeof token !== 'string') throw new AppCheckError('token_invalid', 'token is malformed');
    const parts = token.length <= MAX_TOKEN_LENGTH ? token.split('.') : [];
    if (parts.length !== 3) throw new AppCheckError('token_invalid', 'token is malformed');

    let header: Record<string, unknown>;
    let payload: Partial<JwtPayload>;
    let signature: Uint8Array;
    try {
      // Strict: a token this server issued has exactly one spelling, so anything keyed on
      // the token string (a denylist, a cache, log deduplication) cannot be sidestepped.
      header = JSON.parse(utf8Decode(base64UrlDecodeStrict(parts[0])));
      payload = JSON.parse(utf8Decode(base64UrlDecodeStrict(parts[1])));
      signature = base64UrlDecodeStrict(parts[2]);
    } catch {
      throw new AppCheckError('token_invalid', 'token is malformed');
    }
    // Pin the algorithm: the header is attacker-controlled until the signature checks out.
    if (header === null || typeof header !== 'object' || header.alg !== this.keys.algorithm) {
      throw new AppCheckError('token_invalid', 'unexpected token algorithm');
    }
    if (!(await this.keys.verify(header, signature, utf8(`${parts[0]}.${parts[1]}`)))) {
      throw new AppCheckError('token_invalid', 'token signature is invalid');
    }

    if (
      payload === null ||
      typeof payload !== 'object' ||
      payload.iss !== this.issuer ||
      (payload.plat !== 'ios' && payload.plat !== 'android') ||
      typeof payload.app !== 'string' ||
      typeof payload.iat !== 'number' ||
      typeof payload.exp !== 'number' ||
      typeof payload.sub !== 'string' ||
      typeof payload.cnf !== 'string'
    ) {
      throw new AppCheckError('token_invalid', 'token claims are invalid');
    }
    // A debug token from a development server must not work on one that shares its secret.
    if (payload.dbg !== undefined && !this.acceptDebug) {
      throw new AppCheckError('token_invalid', 'debug tokens are not accepted by this server');
    }
    // Likewise for App Attest development keys, on a server that does not allow them.
    if (payload.dev !== undefined && !this.acceptDevelopment) {
      throw new AppCheckError('token_invalid', 'development tokens are not accepted by this server');
    }
    if (payload.exp <= nowSeconds) throw new AppCheckError('token_expired');
    if (payload.iat > nowSeconds + this.clockSkewSeconds) {
      throw new AppCheckError('token_invalid', 'token was issued in the future');
    }

    return {
      platform: payload.plat,
      appId: payload.app,
      deviceId: payload.sub,
      proofKey: payload.cnf,
      development: payload.dev === 1,
      debug: payload.dbg !== undefined,
      issuedAt: payload.iat,
      expiresAt: payload.exp,
    };
  }
}
