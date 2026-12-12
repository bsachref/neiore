import { AuthorizationMode } from '../common/types/auth.types';
import { validateConfig } from './configuration';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const jwt = (extra = {}) => ({ authentication: { jwt: { secret: SECRET, ...extra } } });

describe('validateConfig', () => {
  it('applies defaults', () => {
    const config = validateConfig({});
    expect(config.authentication).toMatchObject({ defaultStrategy: 'jwt', globalGuard: false });
    expect(config.authorization).toMatchObject({
      enabled: false,
      globalGuard: false,
      mode: AuthorizationMode.CASL,
      defaultBehavior: 'deny',
    });
  });

  it('preserves classes and instances by identity (no cloning)', () => {
    class Factory {
      createForUser() {
        return null as never;
      }
    }
    class Resolver {
      resolve() {
        return null;
      }
    }
    const instance = new Factory();
    const a = validateConfig({
      authorization: { abilityFactory: instance },
      authentication: { userResolver: Resolver },
    });
    expect(a.authorization.abilityFactory).toBe(instance);
    expect(typeof (a.authorization.abilityFactory as Factory).createForUser).toBe('function');
    expect(a.authentication.userResolver).toBe(Resolver);
  });

  it('does not mutate the input', () => {
    const input = jwt();
    validateConfig(input);
    expect(input).toEqual(jwt());
  });

  describe('unknown options', () => {
    it.each([
      [{ foo: 1 }, 'config.foo'],
      [{ authentication: { jwtt: {} } }, 'authentication.jwtt'],
      [{ authentication: { jwt: { secret: SECRET, secrt: 'x' } } }, 'authentication.jwt.secrt'],
      [{ authorization: { enable: true } }, 'authorization.enable'],
      [{ strategies: [] }, 'config.strategies'],
    ])('rejects %j', (config, message) => {
      expect(() => validateConfig(config as never)).toThrow(message);
    });
  });

  describe('jwt', () => {
    it('requires a secret for HMAC algorithms', () => {
      expect(() => validateConfig({ authentication: { jwt: {} } })).toThrow('secret is required');
    });
    it('rejects weak HMAC secrets', () => {
      expect(() => validateConfig(jwt({ secret: 'short' }))).toThrow('at least 32 characters');
    });
    it('rejects unsupported algorithms, including none', () => {
      expect(() => validateConfig(jwt({ algorithm: 'none' }))).toThrow('not supported');
    });
    it('requires publicKey or jwksUri for asymmetric algorithms', () => {
      expect(() => validateConfig({ authentication: { jwt: { algorithm: 'RS256' } } })).toThrow(
        'publicKey',
      );
      expect(() =>
        validateConfig({ authentication: { jwt: { algorithm: 'RS256', publicKey: 'k' } } }),
      ).not.toThrow();
      expect(() =>
        validateConfig({
          authentication: {
            jwt: {
              algorithm: 'ES256',
              jwksUri: 'https://x/jwks',
              issuer: 'https://x',
              audience: 'api',
            },
          },
        }),
      ).not.toThrow();
    });
    it('requires issuer and audience with a jwksUri (token confusion)', () => {
      const base = { algorithm: 'ES256' as const, jwksUri: 'https://x/jwks' };
      expect(() => validateConfig({ authentication: { jwt: base } })).toThrow('required when');
      expect(() =>
        validateConfig({ authentication: { jwt: { ...base, issuer: 'https://x' } } }),
      ).toThrow('audience');
    });
    it('rejects plain-HTTP and credential-bearing jwksUri values except on loopback', () => {
      const jwt = (jwksUri: string) => ({
        authentication: {
          jwt: { algorithm: 'ES256' as const, jwksUri, issuer: 'i', audience: 'a' },
        },
      });
      expect(() => validateConfig(jwt('http://idp.example.com/jwks'))).toThrow('HTTPS');
      expect(() => validateConfig(jwt('https://u:p@idp.example.com/jwks'))).toThrow('HTTPS');
      expect(() => validateConfig(jwt('http://127.0.0.1:9/jwks'))).not.toThrow();
    });
    it('rejects weak secrets, and validates the refresh secret for every algorithm (F-04)', () => {
      expect(() => validateConfig(jwt({ secret: 'a'.repeat(40) }))).toThrow('too weak');
      const rs = (refresh: string) => ({
        authentication: {
          jwt: {
            algorithm: 'RS256' as const,
            publicKey: 'k',
            refreshToken: { secret: refresh },
          },
        },
      });
      expect(() => validateConfig(rs('x'))).toThrow('at least');
      expect(() => validateConfig(rs('z'.repeat(40)))).toThrow('too weak');
      expect(() => validateConfig(rs('r3fr-t0k3n-'.repeat(4)))).not.toThrow();
    });
    it('bounds the clock tolerance', () => {
      expect(() => validateConfig(jwt({ clockTolerance: 301 }))).toThrow('between 0 and 300');
      expect(() => validateConfig(jwt({ clockTolerance: 60 }))).not.toThrow();
    });
    it('rejects jwksUri with HMAC algorithms', () => {
      expect(() => validateConfig(jwt({ jwksUri: 'https://x/jwks' }))).toThrow('asymmetric');
    });
    it('requires a distinct refresh secret', () => {
      expect(() => validateConfig(jwt({ refreshToken: { secret: SECRET } }))).toThrow(
        'must differ',
      );
      expect(() =>
        validateConfig(jwt({ refreshToken: { secret: 'r3fr-t0k3n-'.repeat(4) } })),
      ).not.toThrow();
    });
  });

  describe('providers', () => {
    const factory = () => ({ authenticate: () => undefined });

    it('accepts a factory registration and uses its name as the strategy name', () => {
      const config = validateConfig({
        authentication: { defaultStrategy: 'acme', strategies: [{ name: 'acme', factory }] },
      });
      expect(config.authentication.defaultStrategy).toBe('acme');
    });
    it('rejects reserved and duplicate strategy names', () => {
      expect(() =>
        validateConfig({ authentication: { strategies: [{ name: 'jwt', factory }] } }),
      ).toThrow('reserved');
      expect(() =>
        validateConfig({
          authentication: {
            strategies: [
              { name: 'same', factory },
              { name: 'same', factory },
            ],
          },
        }),
      ).toThrow('already used');
    });
    it('requires exactly one of strategy or factory', () => {
      expect(() =>
        validateConfig({ authentication: { strategies: [{ name: 'acme' } as never] } }),
      ).toThrow('exactly one');
      expect(() =>
        validateConfig({
          authentication: {
            strategies: [{ name: 'acme', factory, strategy: { authenticate: () => 1 } } as never],
          },
        }),
      ).toThrow('exactly one');
    });
    it('requires credentials for enabled social providers', () => {
      expect(() =>
        validateConfig({
          authentication: { social: { google: { enabled: true, callbackURL: '/cb' } } },
        }),
      ).toThrow('clientId');
      expect(() =>
        validateConfig({ authentication: { social: { google: { enabled: false } } } }),
      ).not.toThrow();
      expect(() =>
        validateConfig({
          authentication: {
            social: { facebook: { enabled: true, appId: 'a', appSecret: 'b', callbackURL: '/cb' } },
          },
        }),
      ).not.toThrow();
    });
    it('rejects an unknown default strategy', () => {
      expect(() => validateConfig({ authentication: { defaultStrategy: 'nope' } })).toThrow(
        'does not match any strategy',
      );
    });
    it('requires HTTPS callbacks in production and rejects non-http(s) callbacks always', () => {
      const social = (callbackURL: string) => ({
        authentication: {
          social: { google: { enabled: true, clientId: 'a', clientSecret: 'b', callbackURL } },
        },
      });
      expect(() => validateConfig(social('javascript:alert(1)'))).toThrow('http(s)');
      expect(() => validateConfig(social('not a url'))).toThrow('absolute');
      expect(() => validateConfig(social('//evil.example/cb'))).toThrow('absolute');
      expect(() => validateConfig(social('/auth/google/callback'))).not.toThrow();
      const previous = process.env.NODE_ENV;
      process.env.NODE_ENV = 'production';
      try {
        expect(() => validateConfig(social('http://app.example.com/cb'))).toThrow('HTTPS');
        expect(() => validateConfig(social('https://app.example.com/cb'))).not.toThrow();
      } finally {
        if (previous === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = previous;
      }
    });
    it('keeps provider-style keys out of Community', () => {
      expect(() => validateConfig({ authentication: { oauth2: {} } as never })).toThrow(
        'not a known option',
      );
      expect(() => validateConfig({ authentication: { oidc: {} } as never })).toThrow(
        'not a known option',
      );
    });
    it('validates the dedicated state-cookie secret', () => {
      expect(() =>
        validateConfig({ authentication: { stateCookie: { secret: 'short' } } }),
      ).toThrow('at least');
      expect(() =>
        validateConfig({ authentication: { stateCookie: { secret: 'k3y-s3cr3t-'.repeat(4) } } }),
      ).not.toThrow();
    });
  });

  describe('authorization', () => {
    it('validates enums', () => {
      expect(() => validateConfig({ authorization: { mode: 'x' as never } })).toThrow('mode');
      expect(() => validateConfig({ authorization: { defaultBehavior: 'x' as never } })).toThrow(
        'defaultBehavior',
      );
    });
    it('derives the tenant from the authenticated user when no resolver is configured', () => {
      expect(() => validateConfig({ authorization: { tenancy: { enabled: true } } })).not.toThrow();
    });
    it('validates the tenancy options', () => {
      expect(() =>
        validateConfig({
          authorization: { tenancy: { enabled: true, resourceProperty: 5 as never } },
        }),
      ).toThrow('resourceProperty');
      expect(() =>
        validateConfig({ authorization: { tenancy: { enabled: true, bogus: 1 } as never } }),
      ).toThrow('bogus');
    });
    it('validates authentication.stateStore', () => {
      const ok = { put: async () => undefined, take: async () => null };
      expect(() =>
        validateConfig({ authentication: { stateStore: { mode: 'server', backend: ok } } }),
      ).not.toThrow();
      expect(() => validateConfig({ authentication: { stateStore: { mode: 'server' } } })).toThrow(
        'backend',
      );
      expect(() =>
        validateConfig({ authentication: { stateStore: { mode: 'cookie', backend: ok } } }),
      ).toThrow('only valid');
      expect(() =>
        validateConfig({ authentication: { stateStore: { mode: 'nope' as never } } }),
      ).toThrow('mode');
      expect(() =>
        validateConfig({
          authentication: { stateStore: { mode: 'server', backend: ok, maxAgeSeconds: 1000 } },
        }),
      ).toThrow('maxAgeSeconds');
    });
    it('validates the ability factory shape', () => {
      expect(() => validateConfig({ authorization: { abilityFactory: {} as never } })).toThrow(
        'createForUser',
      );
    });
  });
});
