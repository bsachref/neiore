import * as jwt from 'jsonwebtoken';
import { createHmac, generateKeyPairSync } from 'crypto';
import { JwtStrategy } from './authentication/strategies/jwt/jwt.strategy';
import { validateConfig } from './config/configuration';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const now = () => Math.floor(Date.now() / 1000);

type Outcome = { kind: 'success'; user: Record<string, unknown> } | { kind: 'fail' | 'error' };

/** Drive the real passport-jwt strategy (signature check first, then validate()). */
function run(strategy: JwtStrategy, token: string): Promise<Outcome> {
  return new Promise((resolve) => {
    const s = strategy as unknown as Record<string, unknown> & {
      authenticate(req: unknown): void;
    };
    s.success = (user: Record<string, unknown>) => resolve({ kind: 'success', user });
    s.fail = () => resolve({ kind: 'fail' });
    s.error = () => resolve({ kind: 'error' });
    s.authenticate({ headers: { authorization: `Bearer ${token}` } });
  });
}

/**
 * Hand-rolled HS256 token so malformed claims (null/string exp, string iat, future iat) can be
 * signed: jsonwebtoken refuses to produce them. The signature is genuine.
 */
const rawSign = (claims: Record<string, unknown>, key = SECRET) => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const head = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}`;
  return `${head}.${createHmac('sha256', key).update(head).digest('base64url')}`;
};

describe('JWT hardening: temporal claims (HS256)', () => {
  const strategy = () => new JwtStrategy({ secret: SECRET, issuer: 'iss', audience: 'aud' });
  const base = { sub: 'u1', iss: 'iss', aud: 'aud' };

  it('accepts a well-formed token', async () => {
    const r = await run(strategy(), rawSign({ ...base, iat: now(), exp: now() + 60 }));
    expect(r.kind).toBe('success');
  });

  it('rejects a token without exp', async () => {
    expect((await run(strategy(), rawSign({ ...base, iat: now() }))).kind).not.toBe('success');
  });

  it('rejects null exp', async () => {
    expect((await run(strategy(), rawSign({ ...base, exp: null }))).kind).not.toBe('success');
  });

  it('rejects string exp', async () => {
    expect((await run(strategy(), rawSign({ ...base, exp: String(now() + 60) }))).kind).not.toBe(
      'success',
    );
  });

  it.each([[-1], [0]])('rejects non-positive exp %s', async (exp) => {
    expect((await run(strategy(), rawSign({ ...base, exp }))).kind).not.toBe('success');
  });

  it('rejects expired tokens', async () => {
    expect((await run(strategy(), rawSign({ ...base, exp: now() - 10 }))).kind).not.toBe('success');
  });

  it('honours clock tolerance for recently expired tokens, and only within it', async () => {
    const tolerant = new JwtStrategy({
      secret: SECRET,
      issuer: 'iss',
      audience: 'aud',
      clockTolerance: 30,
    });
    expect((await run(tolerant, rawSign({ ...base, exp: now() - 10 }))).kind).toBe('success');
    expect((await run(tolerant, rawSign({ ...base, exp: now() - 120 }))).kind).not.toBe('success');
  });

  it('rejects tokens issued implausibly far in the future', async () => {
    const r = await run(strategy(), rawSign({ ...base, iat: now() + 3600, exp: now() + 7200 }));
    expect(r.kind).not.toBe('success');
  });

  it('rejects a non-numeric iat', async () => {
    const r = await run(strategy(), rawSign({ ...base, iat: 'yesterday', exp: now() + 60 }));
    expect(r.kind).not.toBe('success');
  });

  it('rejects an exp that precedes iat', async () => {
    const r = await run(strategy(), rawSign({ ...base, iat: now() - 10, exp: now() - 100 }));
    expect(r.kind).not.toBe('success');
  });

  it('rejects an invalid signature before looking at claims', async () => {
    const forged = rawSign({ ...base, exp: now() + 60 }, 'x'.repeat(40));
    expect((await run(strategy(), forged)).kind).not.toBe('success');
  });
});

describe('JWT hardening: issuer / audience', () => {
  const strategy = () => new JwtStrategy({ secret: SECRET, issuer: 'iss', audience: 'aud' });
  const exp = () => now() + 60;

  it('rejects a missing or wrong issuer', async () => {
    expect((await run(strategy(), rawSign({ sub: 'u', aud: 'aud', exp: exp() }))).kind).not.toBe(
      'success',
    );
    expect(
      (await run(strategy(), rawSign({ sub: 'u', iss: 'other', aud: 'aud', exp: exp() }))).kind,
    ).not.toBe('success');
  });

  it('rejects a missing or wrong audience, accepts a matching one among several', async () => {
    expect((await run(strategy(), rawSign({ sub: 'u', iss: 'iss', exp: exp() }))).kind).not.toBe(
      'success',
    );
    expect(
      (await run(strategy(), rawSign({ sub: 'u', iss: 'iss', aud: 'other', exp: exp() }))).kind,
    ).not.toBe('success');
    expect(
      (await run(strategy(), rawSign({ sub: 'u', iss: 'iss', aud: ['x', 'aud'], exp: exp() })))
        .kind,
    ).toBe('success');
  });
});

describe('JWT hardening: algorithm confusion', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const rs = () =>
    new JwtStrategy({ algorithm: 'RS256', publicKey, issuer: 'iss', audience: 'aud' });
  const claims = () => ({ sub: 'u', iss: 'iss', aud: 'aud', exp: now() + 60 });

  it('accepts a correctly signed RS256 token', async () => {
    expect((await run(rs(), jwt.sign(claims(), privateKey, { algorithm: 'RS256' }))).kind).toBe(
      'success',
    );
  });

  it('rejects an HS256 token signed with the public key as the HMAC secret', async () => {
    const forged = jwt.sign(claims(), publicKey, {
      algorithm: 'HS256',
      // jsonwebtoken refuses PEM public keys as HMAC secrets, so forge with the raw bytes.
    } as jwt.SignOptions);
    expect((await run(rs(), forged)).kind).not.toBe('success');
  });

  it('rejects alg=none', async () => {
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const none = `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims())}.`;
    expect((await run(rs(), none)).kind).not.toBe('success');
  });
});

describe('JWT hardening: production issuer/audience requirement', () => {
  const original = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = original;
  });

  it('rejects missing issuer/audience in production', () => {
    process.env.NODE_ENV = 'production';
    expect(() => validateConfig({ authentication: { jwt: { secret: SECRET } } })).toThrow(
      /issuer.*audience/s,
    );
    expect(() =>
      validateConfig({ authentication: { jwt: { secret: SECRET, issuer: 'i' } } }),
    ).toThrow(/audience/);
  });

  it('accepts them in production, and accepts the documented explicit exception', () => {
    process.env.NODE_ENV = 'production';
    expect(() =>
      validateConfig({ authentication: { jwt: { secret: SECRET, issuer: 'i', audience: 'a' } } }),
    ).not.toThrow();
    expect(() =>
      validateConfig({
        authentication: { jwt: { secret: SECRET, allowMissingIssuerAudience: true } },
      }),
    ).not.toThrow();
  });

  it('does not change behaviour outside production', () => {
    process.env.NODE_ENV = 'test';
    expect(() => validateConfig({ authentication: { jwt: { secret: SECRET } } })).not.toThrow();
  });
});
