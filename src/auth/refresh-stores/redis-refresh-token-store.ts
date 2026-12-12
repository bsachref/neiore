import { createHash } from 'crypto';
import type { RefreshTokenStore } from '../../common/types/auth.types';

/** The subset of ioredis used here (any compatible client, or a cluster client, fits). */
export interface RedisEvalClient {
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
}

export interface RedisRefreshTokenStoreOptions {
  /** Isolation boundary (tenant / environment). Part of every key; two namespaces can never see each other's tokens. */
  namespace?: string;
  /** Key prefix. Default `authx:rt`. */
  prefix?: string;
  /**
   * How long a family-revocation marker is kept. MUST be at least the lifetime of your longest refresh token: after the
   * marker expires, a stolen token of that family could not be told apart from an unknown one (it is refused either way,
   * but the family would no longer be flagged). Default 90 days.
   */
  maxTokenLifetimeSeconds?: number;
}

// KEYS[1] token record, KEYS[2] family-revocation marker for (family, subject). ARGV[1] subject digest, ARGV[2] family
// digest, ARGV[3] ttl ms.
// 1 = stored. 0 = a record with this token id already exists (never modified: a consumed token cannot be reset).
// 2 = the family is already revoked for this subject, nothing stored (the token could never be used).
const STORE = `
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
if redis.call('EXISTS', KEYS[2]) == 1 then return 2 end
redis.call('HSET', KEYS[1], 's', ARGV[1], 'f', ARGV[2], 'u', '0')
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1`;

// 1 = consumed now. 0 = unknown, expired, other subject, revoked, family revoked, or ALREADY USED (reuse).
// KEYS[1] token record; ARGV[1] subject digest; ARGV[2] marker prefix. The family marker key is derived from the record
// (prefix .. family digest .. ':' .. subject digest). It is not declared in KEYS because the caller does not know the family;
// instead every key of a namespace carries the SAME hash tag, so the marker is guaranteed to live in the same Redis Cluster
// slot as the token record.
const CONSUME = `
local s = redis.call('HGET', KEYS[1], 's')
if (not s) or s ~= ARGV[1] then return 0 end
local f = redis.call('HGET', KEYS[1], 'f')
if f and redis.call('EXISTS', ARGV[2] .. f .. ':' .. ARGV[1]) == 1 then return 0 end
if redis.call('HGET', KEYS[1], 'u') ~= '0' then return 0 end
redis.call('HSET', KEYS[1], 'u', '1')
return 1`;

const REVOKE = `
local s = redis.call('HGET', KEYS[1], 's')
if s and s == ARGV[1] then redis.call('HSET', KEYS[1], 'u', '2') end
return 1`;

// The marker is per (family, subject): another subject can neither clear nor replace it. An existing marker is never
// shortened.
const REVOKE_FAMILY = `
local cur = redis.call('PTTL', KEYS[1])
if cur < tonumber(ARGV[1]) then redis.call('SET', KEYS[1], '1', 'PX', ARGV[1]) end
return 1`;

const sha = (...parts: string[]) => createHash('sha256').update(parts.join('\u0000')).digest('hex');

/**
 * Redis-backed {@link RefreshTokenStore}. Requires Redis >= 6 (Lua scripting; every step is ONE atomic script, so a token
 * can be consumed exactly once across any number of application instances).
 *
 *  - Only SHA-256 digests of token identifiers, subjects and family ids are stored, never the identifiers themselves.
 *  - A used token's record stays until it would have expired, so a replay is recognised as reuse, not as "unknown".
 *  - `revokeFamily` writes one marker (per family and subject, never cleared or replaced by anyone else) that invalidates
 *    every token of the family, including tokens whose `store()` was still in flight when the family was revoked.
 *  - A token id is stored once: a duplicate `store` throws and never touches the existing record, so a consumed token can
 *    not be reset to unused. A token stored into an already revoked family is not stored at all (it could never be used).
 *  - All keys of a namespace share a Redis Cluster hash tag. NOTE: a Redis failover can lose the most recent writes
 *    (replication is asynchronous): a consume or revocation acknowledged by the old primary may be missing on the new one.
 *  - Every key has a TTL: nothing stays in Redis after expiry.
 *  - Redis errors are thrown, never swallowed: the auth service treats a throwing `consume` as "unavailable" (fail closed).
 */
export class RedisRefreshTokenStore implements RefreshTokenStore {
  private readonly ns: string;
  private readonly prefix: string;
  private readonly familyTtlMs: number;
  constructor(
    private readonly redis: RedisEvalClient,
    options: RedisRefreshTokenStoreOptions = {},
  ) {
    this.ns = options.namespace ?? 'default';
    this.prefix = options.prefix ?? 'authx:rt';
    const life = options.maxTokenLifetimeSeconds ?? 90 * 24 * 3600;
    if (!Number.isInteger(life) || life < 60)
      throw new Error('maxTokenLifetimeSeconds must be an integer >= 60');
    this.familyTtlMs = life * 1000;
  }

  // `{...}` is a Redis Cluster hash tag: every key of one namespace maps to the same slot, so scripts that touch a token
  // and its family marker are valid on Redis Cluster. (The price: one namespace lives on one shard.)
  private tag() {
    return `${this.prefix}:{${sha('t', this.ns)}}`;
  }
  private tokenKey(tokenId: string) {
    return `${this.tag()}:t:${sha('t', this.ns, tokenId)}`;
  }
  private familyKey(familyId: string, subject: string) {
    return `${this.tag()}:f:${sha('f', this.ns, familyId)}:${this.subject(subject)}`;
  }
  private subject(subject: string) {
    return sha('s', this.ns, subject);
  }

  async store(
    tokenId: string,
    subject: string,
    expiresAtSeconds: number,
    familyId?: string,
  ): Promise<void> {
    const ttl = Math.floor(expiresAtSeconds * 1000 - Date.now());
    if (ttl <= 0) return; // already expired: nothing to remember, and it can never be consumed
    const fam = familyId ?? tokenId;
    const r = await this.redis.eval(
      STORE,
      2,
      this.tokenKey(tokenId),
      this.familyKey(fam, subject),
      this.subject(subject),
      sha('f', this.ns, fam),
      ttl,
    );
    if (r === 0) throw new Error('refresh token not stored: duplicate token id');
  }

  async consume(tokenId: string, subject: string): Promise<boolean> {
    const r = await this.redis.eval(
      CONSUME,
      1,
      this.tokenKey(tokenId),
      this.subject(subject),
      `${this.tag()}:f:`,
    );
    return r === 1;
  }

  async revoke(tokenId: string, subject: string): Promise<void> {
    await this.redis.eval(REVOKE, 1, this.tokenKey(tokenId), this.subject(subject));
  }

  async revokeFamily(familyId: string, subject: string): Promise<void> {
    await this.redis.eval(REVOKE_FAMILY, 1, this.familyKey(familyId, subject), this.familyTtlMs);
  }
}
