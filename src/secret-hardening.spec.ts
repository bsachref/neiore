import { generateSecret } from './common/utils/secret.util';
import { validateConfig } from './config/configuration';

const cfg = (secret: string, extra: object = {}) =>
  validateConfig({
    authentication: { jwt: { secret, issuer: 'i', audience: 'a', ...extra } },
  });

describe('secret validation', () => {
  const original = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = original;
  });

  it.each([
    'changeme'.repeat(5),
    'your-secret-key-your-secret-key-1234',
    'REPLACE_ME_WITH_A_REAL_SECRET_VALUE_1',
    'password1234password1234password1234',
    'secretsecretsecretsecretsecret12345',
    'abcdefghijklmnopqrstuvwxyz0123456789',
    '0123456789012345678901234567890123',
  ])('rejects the known weak/placeholder secret %s in production', (secret) => {
    process.env.NODE_ENV = 'production';
    expect(() => cfg(secret)).toThrow(/weak|placeholder/i);
  });

  it('never includes the secret in the error message', () => {
    process.env.NODE_ENV = 'production';
    const secret = 'changeme-changeme-changeme-changeme';
    try {
      cfg(secret);
      throw new Error('expected validateConfig to throw');
    } catch (e) {
      expect(String((e as Error).message)).not.toContain(secret);
    }
  });

  it('does not apply the placeholder list outside production (existing dev/test setups keep working)', () => {
    process.env.NODE_ENV = 'test';
    expect(() => cfg('changeme'.repeat(5))).not.toThrow();
  });

  it('still enforces the length/diversity floor everywhere', () => {
    process.env.NODE_ENV = 'test';
    expect(() => cfg('short')).toThrow(/at least 32/);
    expect(() => cfg('a'.repeat(40))).toThrow(/too weak/);
  });

  it('accepts a generated 256-bit secret in production', () => {
    process.env.NODE_ENV = 'production';
    expect(() => cfg(generateSecret())).not.toThrow();
  });
});

describe('generateSecret', () => {
  it('returns 256 bits of CSPRNG output, url-safe, different each time', () => {
    const a = generateSecret();
    const b = generateSecret();
    expect(Buffer.from(a, 'base64url')).toHaveLength(32);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
  });

  it('refuses sizes below 256 bits', () => {
    expect(() => generateSecret(16)).toThrow(/at least 32/);
  });
});
