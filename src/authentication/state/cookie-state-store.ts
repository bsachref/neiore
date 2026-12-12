import { createHmac, randomBytes, timingSafeEqual } from 'crypto';

export interface CookieStateOptions {
  /** Force the Secure flag. Defaults to true behind HTTPS / in production. */
  secure?: boolean;
  /** Lifetime of the state cookie. Default 600 seconds. */
  maxAgeSeconds?: number;
  /** Dedicated signing secret. When omitted, a key is derived from the provider client secret. */
  secret?: string;
}

/**
 * Request key under which a strategy can hand a small JSON context (for example an OIDC nonce) to
 * the state store. The store signs it into the state cookie on the authorization request and
 * restores it on the same request key when the callback is verified.
 */
export const STATE_CONTEXT = Symbol.for('authx.state-context');

interface Request {
  headers?: {
    cookie?: string;
    'x-forwarded-proto'?: string;
    [key: string]: string | undefined;
  };
  secure?: boolean;
  res?: Response;
}

interface Response {
  setHeader(name: string, value: string | string[]): void;
  getHeader?(name: string): string | string[] | undefined;
}

interface StatePayload {
  h: string; // handle sent as `state`
  v?: string; // PKCE code verifier
  c?: unknown; // strategy context (e.g. OIDC nonce), see STATE_CONTEXT
  a?: unknown; // application state
  e: number; // expiry (ms epoch)
}

const getContext = (req: object): unknown => (req as Record<symbol, unknown>)[STATE_CONTEXT];
const setContext = (req: object, value: unknown): void => {
  (req as Record<symbol, unknown>)[STATE_CONTEXT] = value;
};

const b64 = (value: string | Buffer) => Buffer.from(value).toString('base64url');

/**
 * Stateless OAuth state/PKCE/nonce store.
 *
 * The authorization request stores its state in a signed, HttpOnly, SameSite=Lax cookie that is
 * read back (and cleared) on the callback. It works without `express-session`.
 * A purpose-specific key is derived from the provider secret to avoid direct key reuse.
 * Note: cookie clearing is client-side; strict replay prevention across concurrent callback requests
 * requires a server-side state store and cannot be guaranteed by stateless cookies alone.
 */
export class CookieStateStore {
  private readonly cookiePrefix: string;
  private readonly maxAge: number;
  private readonly signingKey: Buffer;

  constructor(
    name: string,
    secret: string,
    private readonly options: CookieStateOptions = {},
  ) {
    this.cookiePrefix = `authx_${name.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
    const keyMaterial = options.secret ?? secret;
    if (typeof keyMaterial !== 'string' || keyMaterial.length === 0) {
      throw new Error('OAuth state signing secret must be a non-empty string');
    }
    this.signingKey = createHmac('sha256', keyMaterial)
      .update('authx:oauth-state-cookie:v1')
      .digest();
    this.maxAge = options.maxAgeSeconds ?? 600;
    if (!Number.isFinite(this.maxAge) || this.maxAge <= 0 || this.maxAge > 900) {
      throw new Error('OAuth state cookie maxAgeSeconds must be between 1 and 900');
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
    try {
      cb(null, this.issue(req, { v: verifier, a: appState, c: getContext(req) }));
    } catch (err) {
      cb(err as Error);
    }
  };

  /** passport-oauth2 verify (arity 4). Yields the PKCE verifier (string) or `true`. */
  readonly verify = (
    req: Request,
    providedState: string,
    _meta: unknown,
    cb: (err: Error | null, ok?: string | boolean, info?: unknown) => void,
  ): void => {
    try {
      const payload = this.consume(req, providedState);
      if (!payload)
        return cb(null, false, { message: 'Invalid or expired authorization request state.' });
      if (payload.c !== undefined) setContext(req, payload.c);
      cb(null, payload.v ?? true, payload.a);
    } catch (err) {
      cb(err as Error);
    }
  };

  private sign(data: string): string {
    return createHmac('sha256', this.signingKey).update(data).digest('base64url');
  }

  private issue(req: Request, data: Pick<StatePayload, 'v' | 'c' | 'a'>): string {
    const res = req?.res;
    if (!res || typeof res.setHeader !== 'function') {
      throw new Error(
        'Unable to store OAuth state: the response object is not available on the request',
      );
    }
    const handle = randomBytes(24).toString('base64url');
    const payload: StatePayload = { ...data, h: handle, e: Date.now() + this.maxAge * 1000 };
    const body = b64(JSON.stringify(payload));
    // One cookie per state handle permits concurrent login attempts in separate tabs.
    this.setCookie(req, res, handle, `${body}.${this.sign(body)}`, this.maxAge);
    return handle;
  }

  private consume(req: Request, providedState: string): StatePayload | null {
    if (!providedState || !/^[A-Za-z0-9_-]{20,80}$/.test(providedState)) return null;
    const raw = this.readCookie(req, providedState);
    if (!raw) return null;

    const [body, signature] = raw.split('.');
    if (!body || !signature) return null;
    const expected = Buffer.from(this.sign(body));
    const actual = Buffer.from(signature);
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;

    if (body.length > 16_384 || signature.length > 128) return null;

    let payload: StatePayload;
    try {
      payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (
      !payload ||
      typeof payload.h !== 'string' ||
      typeof payload.e !== 'number' ||
      !Number.isFinite(payload.e) ||
      payload.e <= Date.now() ||
      payload.h !== providedState ||
      (payload.v !== undefined && typeof payload.v !== 'string') ||
      (payload.a !== undefined &&
        !['object', 'string', 'number', 'boolean'].includes(typeof payload.a)) ||
      (payload.c !== undefined &&
        (typeof payload.c !== 'object' || payload.c === null || Array.isArray(payload.c)))
    ) {
      return null;
    }
    const a = Buffer.from(payload.h);
    const b = Buffer.from(providedState);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

    // Clear only after the signature, expiry and supplied state all validate. Invalid callbacks
    // must not be able to consume a legitimate in-flight login attempt.
    if (req.res?.setHeader) this.setCookie(req, req.res, providedState, '', 0);
    return payload;
  }

  private readCookie(req: Request, handle: string): string | undefined {
    const header: string | undefined = req?.headers?.['cookie'];
    if (!header) return undefined;
    for (const part of header.split(';')) {
      const index = part.indexOf('=');
      if (index === -1) continue;
      if (part.slice(0, index).trim() === this.cookieName(handle))
        return part.slice(index + 1).trim();
    }
    return undefined;
  }

  private cookieName(handle: string): string {
    return `${this.cookiePrefix}_${handle}`;
  }

  private setCookie(
    req: Request,
    res: Response,
    handle: string,
    value: string,
    maxAge: number,
  ): void {
    const secure =
      this.options.secure ??
      (req.secure === true ||
        req.headers?.['x-forwarded-proto'] === 'https' ||
        process.env.NODE_ENV === 'production');
    const cookie = [
      `${this.cookieName(handle)}=${value}`,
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
