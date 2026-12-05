/**
 * What went wrong, as clients see it in `{ "error": { "code" } }`. Each code has a fixed
 * HTTP status and public message. 4xx codes are for the client to act on (fix the request,
 * get a new challenge, attest again, refresh the token); 5xx codes point at the server's
 * configuration, a bug, or an unreachable provider.
 */
export type AppCheckErrorCode =
  | 'invalid_request'
  | 'payload_too_large'
  | 'invalid_challenge'
  | 'attestation_rejected'
  | 'assertion_rejected'
  | 'unknown_key'
  | 'reattestation_required'
  | 'provider_unavailable'
  | 'platform_not_configured'
  | 'not_found'
  | 'method_not_allowed'
  | 'token_missing'
  | 'token_invalid'
  | 'token_expired'
  | 'proof_missing'
  | 'proof_invalid'
  | 'misconfigured'
  | 'internal_error';

/** HTTP status and client-safe message of each code. */
const DETAILS: Record<AppCheckErrorCode, { status: number; message: string }> = {
  invalid_request: { status: 400, message: 'The request is malformed.' },
  payload_too_large: { status: 413, message: 'The request body is too large.' },
  invalid_challenge: { status: 400, message: 'The challenge is invalid, expired or already used. Request a new one.' },
  attestation_rejected: { status: 403, message: 'The attestation was rejected.' },
  assertion_rejected: { status: 403, message: 'The assertion was rejected.' },
  unknown_key: { status: 401, message: 'The device key is not registered. Attest again.' },
  reattestation_required: { status: 401, message: 'The device must attest again.' },
  provider_unavailable: { status: 503, message: 'The attestation provider is temporarily unavailable. Retry later.' },
  platform_not_configured: { status: 404, message: 'This platform is not enabled.' },
  not_found: { status: 404, message: 'Not found.' },
  method_not_allowed: { status: 405, message: 'Method not allowed.' },
  token_missing: { status: 401, message: 'An app check token is required.' },
  token_invalid: { status: 401, message: 'The app check token is invalid.' },
  token_expired: { status: 401, message: 'The app check token has expired.' },
  proof_missing: { status: 401, message: 'A request proof is required.' },
  proof_invalid: { status: 401, message: 'The request proof is invalid.' },
  misconfigured: { status: 500, message: 'The server is misconfigured.' },
  internal_error: { status: 500, message: 'Internal error.' },
};

/**
 * Every failure the library reports. `message` carries the specific reason and is
 * meant for server logs; `publicMessage` is the generic text safe to send to clients.
 */
export class AppCheckError extends Error {
  readonly code: AppCheckErrorCode;
  /** The HTTP status to answer with. */
  readonly status: number;
  readonly publicMessage: string;
  /** Seconds for a `Retry-After` header, when the provider asked for a pause. */
  readonly retryAfterSeconds?: number;

  constructor(code: AppCheckErrorCode, message?: string, options?: { cause?: unknown; retryAfterSeconds?: number }) {
    super(message ?? DETAILS[code].message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'AppCheckError';
    this.code = code;
    this.status = DETAILS[code].status;
    this.publicMessage = DETAILS[code].message;
    this.retryAfterSeconds = options?.retryAfterSeconds;
  }
}

/**
 * Recognises an `AppCheckError` by its name and code rather than `instanceof`, so errors
 * from another copy of the library (its other module format, say) are recognised too.
 */
export function isAppCheckError(error: unknown): error is AppCheckError {
  return error instanceof Error && error.name === 'AppCheckError' && typeof (error as AppCheckError).code === 'string';
}
