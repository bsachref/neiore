import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { STATE_CONTEXT } from './cookie-state-store';

/**
 * Storage backend for server-side OAuth state records. Implementations must make `take` atomic
 * (get-and-delete) so a state value can be consumed exactly once, even across concurrent callbacks
 * and across application instances.
 */
export interface OAuthStateBackend {
  /**
   * Store `value` under `key` for `ttlSeconds`. `bucket` identifies the browser that started the
   * flow: when it holds more than `maxPerBucket` live records the oldest ones are discarded.
   */
  put(
    key: string,
    value: string,
    ttlSeconds: number,
    bucket: string,
    maxPerBucket: number,
  ): Promise<void>;
  /** Atomically return and delete the value, or `null` when missing or expired. */
  take(key: string): Promise<string | null>;
}

export interface ServerStateOptions {
  backend: OAuthStateBackend;
  /** Record lifetime. Default 600 seconds, maximum 900. */
  maxAgeSeconds?: number;
  /** Outstanding (unconsumed) records allowed per browser. Default 10, 1..100. */
  maxOutstandingPerBrowser?: number;
  /** Force the Secure flag on the browser-binding cookie. Defaults to true behind HTTPS / in production. */
  secure?: boolean;
}

interface Request {
  headers?: { cookie?: string; 'x-forwarded-proto'?: string; [key: string]: string | undefined };
  secure?: boolean;
  res?: {
    setHeader(name: string, value: string | string[]): void;
    getHeader?(name: string): string | string[] | undefined;
  };
}

interface StateRecord {
  n: string; // provider (callback) name the state was issued for
  b: string; // sha256 of the browser-binding secret
  v?: string; // PKCE code verifier
  c?: unknown; // strategy context (e.g. OIDC nonce)
  a?: unknown; // application state
  e: number; // expiry (ms epoch)
}

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const HANDLE = /^[A-Za-z0-9_-]{40,64}$/;
const BINDING = /^[A-Za-z0-9_-]{40,64}$/;

/**
 * OAuth state/PKCE/nonce store that keeps everything on the server.
 *
 *  - `state` is a 256-bit random handle; the PKCE verifier, nonce and application state never reach
 *    the browser.
 *  - Each record is bound to the browser that started the flow through a random, HttpOnly
 *    SameSite=Lax binding cookie (only its hash is stored), and to the provider it was issued for.
 *  - A record is consumed atomically on first use, so a callback can never be replayed.
 *  - Records expire and the number outstanding per browser is capped.
 *  - No provider client secret is used as key material.
 *
 * A presented, well-formed handle is consumed even when the binding check then fails: an attacker
 * holding a stolen `state` value can at worst make that one login attempt fail, never complete it.
 */
export class ServerStateStore {
  private readonly cookieName: string;
  private readonly maxAge: number;
  private readonly maxPerBrowser: number;

  constructor(
    private readonly name: string,
    private readonly options: ServerStateOptions,
  ) {
    if (!options?.backend || typeof options.backend.put !== 'function') {
      throw new Error('authentication.stateStore.backend must implement put() and take()');
    }
    this.cookieName = `authx_sb_${name.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
    this.maxAge = options.maxAgeSeconds ?? 600;
    this.maxPerBrowser = options.maxOutstandingPerBrowser ?? 10;
    if (!Number.isInteger(this.maxAge) || this.maxAge < 1 || this.maxAge > 900) {
      throw new Error('OAuth state maxAgeSeconds must be an integer between 1 and 900');
    }
    if (
      !Number.isInteger(this.maxPerBrowser) ||
      this.maxPerBrowser < 1 ||
      this.maxPerBrowser > 100
    ) {
      throw new Error('OAuth state maxOutstandingPerBrowser must be an integer between 1 and 100');
    }
  }

  /** passport-oauth2 store (arity 5 so that PKCE verifiers are passed in). */
  readonly store = (
    req: Request,
    verifier: string | undefined,
    appState: unknown,
    _meta: unknown,
    cb: (err: Error | null, handle?: string) => void,
  ): void => {
    this.issue(req, verifier, appState).then(
      (handle) => cb(null, handle),
      (err) => cb(err as Error),
    );
  };

  /** passport-oauth2 verify (arity 4). Yields the PKCE verifier (string) or `true`. */
  readonly verify = (
    req: Request,
    providedState: string,
    _meta: unknown,
    cb: (err: Error | null, ok?: string | boolean, info?: unknown) => void,
  ): void => {
    this.consume(req, providedState).then(
      (record) => {
        if (!record) {
          return cb(null, false, { message: 'Invalid or expired authorization request state.' });
        }
        if (record.c !== undefined) (req as Record<symbol, unknown>)[STATE_CONTEXT] = record.c;
        cb(null, record.v ?? true, record.a);
      },
      (err) => cb(err as Error),
    );
  };

  private async issue(req: Request, verifier: string | undefined, appState: unknown) {
    const res = req?.res;
    if (!res || typeof res.setHeader !== 'function') {
      throw new Error(
        'Unable to store OAuth state: the response object is not available on the request',
      );
    }
    let binding = this.readBinding(req);
    if (!binding) binding = randomBytes(32).toString('base64url');

    const handle = randomBytes(32).toString('base64url');
    const bindingHash = sha256(binding);
    const record: StateRecord = {
      n: this.name,
      b: bindingHash,
      v: verifier,
      c: (req as Record<symbol, unknown>)[STATE_CONTEXT],
      a: appState,
      e: Date.now() + this.maxAge * 1000,
    };
    await this.options.backend.put(
      this.key(handle),
      JSON.stringify(record),
      this.maxAge,
      `${this.name}:${bindingHash}`,
      this.maxPerBrowser,
    );
    // Refresh the binding cookie on every authorization request so it outlives its newest record.
    this.setBindingCookie(req, res, binding, this.maxAge);
    return handle;
  }

  private async consume(req: Request, providedState: string): Promise<StateRecord | null> {
    if (typeof providedState !== 'string' || !HANDLE.test(providedState)) return null;
    const binding = this.readBinding(req);
    const raw = await this.options.backend.take(this.key(providedState));
    if (!raw) return null; // unknown, expired or already used
    let record: StateRecord;
    try {
      record = JSON.parse(raw);
    } catch {
      return null;
    }
    if (
      !record ||
      record.n !== this.name ||
      typeof record.b !== 'string' ||
      typeof record.e !== 'number' ||
      record.e <= Date.now() ||
      (record.v !== undefined && typeof record.v !== 'string')
    ) {
      return null;
    }
    if (!binding) return null;
    const expected = Buffer.from(record.b);
    const actual = Buffer.from(sha256(binding));
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;
    return record;
  }

  private key(handle: string): string {
    return `authx:oauth-state:${this.name}:${handle}`;
  }

  private readBinding(req: Request): string | undefined {
    const header = req?.headers?.['cookie'];
    if (!header) return undefined;
    for (const part of header.split(';')) {
      const index = part.indexOf('=');
      if (index === -1) continue;
      if (part.slice(0, index).trim() === this.cookieName) {
        const value = part.slice(index + 1).trim();
        return BINDING.test(value) ? value : undefined;
      }
    }
    return undefined;
  }

  private setBindingCookie(
    req: Request,
    res: NonNullable<Request['res']>,
    value: string,
    maxAge: number,
  ): void {
    const secure =
      this.options.secure ??
      (req.secure === true ||
        req.headers?.['x-forwarded-proto'] === 'https' ||
        process.env.NODE_ENV === 'production');
    const cookie = [
      `${this.cookieName}=${value}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${maxAge}`,
      secure ? 'Secure' : '',
    ]
      .filter(Boolean)
      .join('; ');
    const previous = res.getHeader?.('Set-Cookie');
    const list = previous ? (Array.isArray(previous) ? previous : [String(previous)]) : [];
    res.setHeader('Set-Cookie', [...list, cookie]);
  }
}

/**
 * In-process backend. Correct for a single application instance only: with several instances
 * (or restarts between redirect and callback) use `RedisStateBackend` or your own backend.
 * Memory is bounded by `maxEntries` (oldest records are evicted first).
 */
export class InMemoryStateBackend implements OAuthStateBackend {
  private readonly entries = new Map<string, { value: string; expires: number; bucket: string }>();
  private readonly buckets = new Map<string, string[]>();

  constructor(
    private readonly maxEntries = 10_000,
    private readonly now: () => number = Date.now,
  ) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new Error('maxEntries must be a positive integer');
    }
  }

  get size(): number {
    return this.entries.size;
  }

  async put(
    key: string,
    value: string,
    ttlSeconds: number,
    bucket: string,
    maxPerBucket: number,
  ): Promise<void> {
    this.sweep();
    this.entries.set(key, { value, expires: this.now() + ttlSeconds * 1000, bucket });
    const keys = this.buckets.get(bucket) ?? [];
    keys.push(key);
    this.buckets.set(bucket, keys);
    while (keys.length > maxPerBucket) this.drop(keys.shift() as string);
    // Global bound: Map preserves insertion order, so the first key is the oldest.
    while (this.entries.size > this.maxEntries) {
      this.drop(this.entries.keys().next().value as string);
    }
  }

  async take(key: string): Promise<string | null> {
    const entry = this.entries.get(key);
    if (!entry) return null;
    this.drop(key);
    return entry.expires > this.now() ? entry.value : null;
  }

  private drop(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    this.entries.delete(key);
    const keys = this.buckets.get(entry.bucket);
    if (keys) {
      const i = keys.indexOf(key);
      if (i !== -1) keys.splice(i, 1);
      if (keys.length === 0) this.buckets.delete(entry.bucket);
    }
  }

  private sweep(): void {
    const now = this.now();
    for (const [key, entry] of this.entries) {
      if (entry.expires <= now) this.drop(key);
      else break; // insertion order is expiry order for a fixed TTL; stop at the first live one
    }
  }
}

/** The subset of an ioredis-compatible client used by `RedisStateBackend`. */
export interface RedisLikeClient {
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
  getdel(key: string): Promise<string | null>;
  zadd(key: string, score: number, member: string): Promise<unknown>;
  zremrangebyscore(key: string, min: number | string, max: number | string): Promise<unknown>;
  zrange(key: string, start: number, stop: number): Promise<string[]>;
  zrem(key: string, ...members: string[]): Promise<unknown>;
  del(...keys: string[]): Promise<unknown>;
  expire(key: string, seconds: number): Promise<unknown>;
}

/**
 * Redis backend (Redis >= 6.2 for GETDEL). `take` is a single atomic GETDEL, so a state can be
 * consumed once across every application instance. The per-browser cap is enforced with a sorted
 * set per browser and is approximate under heavy concurrency; it bounds memory, not security.
 */
export class RedisStateBackend implements OAuthStateBackend {
  constructor(
    private readonly client: RedisLikeClient,
    private readonly prefix = 'authx:',
  ) {}

  async put(
    key: string,
    value: string,
    ttlSeconds: number,
    bucket: string,
    maxPerBucket: number,
  ): Promise<void> {
    const now = Date.now();
    const bucketKey = `${this.prefix}bucket:${bucket}`;
    await this.client.set(this.prefix + key, value, 'EX', ttlSeconds);
    await this.client.zadd(bucketKey, now + ttlSeconds * 1000, key);
    await this.client.zremrangebyscore(bucketKey, '-inf', now);
    await this.client.expire(bucketKey, ttlSeconds);
    const members = await this.client.zrange(bucketKey, 0, -(maxPerBucket + 1));
    if (members.length > 0) {
      await this.client.del(...members.map((m) => this.prefix + m));
      await this.client.zrem(bucketKey, ...members);
    }
  }

  async take(key: string): Promise<string | null> {
    return this.client.getdel(this.prefix + key);
  }
}
