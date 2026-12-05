import { AppCheckError } from './errors';
import { base64UrlDecodeStrict, base64UrlEncode, utf8 } from './util/bytes';
import { randomBytes, type HmacKeyRing } from './util/crypto';

// Never a prefix of a JWT signing input (those are pure base64url and dots),
// so a challenge MAC can't be passed off as a token signature or vice versa.
const MAC_CONTEXT = 'app-check:challenge:v1:';
/** An issued challenge has about 73 characters; longer input is refused unparsed. */
const MAX_CHALLENGE_LENGTH = 128;

export interface Challenge {
  challenge: string;
  /** Unix seconds. */
  expiresAt: number;
}

export interface VerifiedChallenge {
  /** Random part, unique per challenge; the key for one-time-use tracking. */
  id: string;
  /** Unix seconds. */
  expiresAt: number;
}

/**
 * Stateless challenges: `<expiry>.<random>.<mac>`. The server keeps nothing
 * between issuing and verifying, so issuing costs no storage operation.
 *
 * `expiry` is in Unix seconds, written in base 36; `random` is 16 random bytes and `mac`
 * the HMAC-SHA256 of `MAC_CONTEXT` + `<expiry>.<random>`, both base64url.
 */
export class ChallengeService {
  constructor(
    private readonly keys: HmacKeyRing,
    private readonly ttlSeconds: number,
  ) {}

  async issue(nowSeconds: number): Promise<Challenge> {
    const expiresAt = nowSeconds + this.ttlSeconds;
    const body = `${expiresAt.toString(36)}.${base64UrlEncode(randomBytes(16))}`;
    const mac = await this.keys.sign(utf8(MAC_CONTEXT + body));
    return { challenge: `${body}.${base64UrlEncode(mac)}`, expiresAt };
  }

  /** Checks that this server issued the challenge and that it has not expired. One-time use is up to the caller. */
  async verify(challenge: string, nowSeconds: number): Promise<VerifiedChallenge> {
    const parts = challenge.length <= MAX_CHALLENGE_LENGTH ? challenge.split('.') : [];
    if (parts.length !== 3 || !/^[0-9a-z]{1,11}$/.test(parts[0])) {
      throw new AppCheckError('invalid_challenge', 'challenge is malformed');
    }
    let mac: Uint8Array;
    try {
      mac = base64UrlDecodeStrict(parts[2]);
    } catch {
      throw new AppCheckError('invalid_challenge', 'challenge is malformed');
    }
    if (!(await this.keys.verify(mac, utf8(`${MAC_CONTEXT}${parts[0]}.${parts[1]}`)))) {
      throw new AppCheckError('invalid_challenge', 'challenge was not issued by this server');
    }
    const expiresAt = parseInt(parts[0], 36);
    if (expiresAt <= nowSeconds) throw new AppCheckError('invalid_challenge', 'challenge has expired');
    return { id: parts[1], expiresAt };
  }
}
