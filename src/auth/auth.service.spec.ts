import { generateKeyPairSync } from 'crypto';
import * as jwt from 'jsonwebtoken';
import { UnauthorizedException } from '@nestjs/common';
import { validateConfig } from '../config/configuration';
import { AuthService } from './auth.service';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const REFRESH = 'r3fr-t0k3n-'.repeat(4);
const service = (jwtConfig: any) =>
  new AuthService(validateConfig({ authentication: { jwt: jwtConfig } }));

describe('AuthService', () => {
  describe('generateTokens', () => {
    it('signs an HS256 access token with issuer, audience and expiry', async () => {
      const { accessToken, refreshToken } = await service({
        secret: SECRET,
        issuer: 'iss',
        audience: 'aud',
        expiresIn: '10m',
      }).generateTokens({
        sub: 'u1',
        roles: ['a'],
      });
      const claims = jwt.verify(accessToken, SECRET, {
        issuer: 'iss',
        audience: 'aud',
      }) as jwt.JwtPayload;
      expect(claims).toMatchObject({ sub: 'u1', roles: ['a'] });
      expect(claims.exp! - claims.iat!).toBe(600);
      expect(refreshToken).toBeUndefined();
    });

    it('omits issuer/audience when not configured (no jsonwebtoken validation error)', async () => {
      await expect(
        service({ secret: SECRET }).generateTokens({ sub: 'u1' }),
      ).resolves.toHaveProperty('accessToken');
    });

    it('ignores registered claims supplied in the payload', async () => {
      const { accessToken } = await service({ secret: SECRET, expiresIn: '1m' }).generateTokens({
        sub: 'u1',
        exp: 1,
        iat: 1,
        iss: 'x',
      });
      const claims = jwt.decode(accessToken) as jwt.JwtPayload;
      expect(claims.exp).toBeGreaterThan(Date.now() / 1000);
      expect(claims.iss).toBeUndefined();
    });

    it('requires a subject', async () => {
      await expect(service({ secret: SECRET }).generateTokens({} as never)).rejects.toThrow('sub');
    });

    it('signs with the private key for asymmetric algorithms and demands one', async () => {
      const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
      const pub = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const priv = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const { accessToken } = await service({
        algorithm: 'RS256',
        publicKey: pub,
        privateKey: priv,
      }).generateTokens({ sub: 'u1' });
      expect(jwt.verify(accessToken, pub, { algorithms: ['RS256'] })).toMatchObject({ sub: 'u1' });
      await expect(
        service({ algorithm: 'RS256', publicKey: pub }).generateTokens({ sub: 'u1' }),
      ).rejects.toThrow('privateKey');
    });

    it('throws without jwt configuration', async () => {
      await expect(
        new AuthService(validateConfig({})).generateTokens({ sub: 'u1' }),
      ).rejects.toThrow('JWT configuration');
    });
  });

  describe('refresh tokens', () => {
    const svc = () =>
      service({ secret: SECRET, refreshToken: { secret: REFRESH, expiresIn: '1h' } });

    it('verifies a refresh token and exchanges it for a new pair', async () => {
      const s = svc();
      const { refreshToken } = await s.generateTokens({ sub: 'u1', roles: ['r'] });
      expect(await s.verifyRefreshToken(refreshToken!)).toMatchObject({
        sub: 'u1',
        token_use: 'refresh',
      });
      const next = await s.refreshTokens(refreshToken!, (claims) => ({
        ...claims,
        roles: ['reloaded'],
      }));
      expect(jwt.decode(next.accessToken)).toMatchObject({ sub: 'u1', roles: ['reloaded'] });
      expect(jwt.decode(next.accessToken)).not.toHaveProperty('token_use');
    });

    it('rotates refresh tokens atomically when a store is configured', async () => {
      const records = new Map<string, { sub: string; exp: number }>();
      const store = {
        store: jest.fn((id: string, sub: string, exp: number) => {
          records.set(id, { sub, exp });
        }),
        consume: jest.fn((id: string, sub: string) => {
          const record = records.get(id);
          if (!record || record.sub !== sub || record.exp <= Math.floor(Date.now() / 1000)) {
            return false;
          }
          records.delete(id);
          return true;
        }),
        revoke: jest.fn((id: string, sub: string) => {
          if (records.get(id)?.sub === sub) records.delete(id);
        }),
      };
      const s = new AuthService(
        validateConfig({
          authentication: {
            jwt: { secret: SECRET, refreshToken: { secret: REFRESH, expiresIn: '1h' } },
            refreshTokenStore: store,
          },
        }),
      );
      const pair = await s.generateTokens({ sub: 'u1' });
      expect(store.store).toHaveBeenCalledTimes(1);
      await s.refreshTokens(pair.refreshToken!);
      await expect(s.refreshTokens(pair.refreshToken!)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    });

    it('does not consume a refresh token when the claims transform fails', async () => {
      const records = new Set<string>();
      const store = {
        store: (id: string) => {
          records.add(id);
        },
        consume: jest.fn((id: string) => records.delete(id)),
        revoke: (id: string) => {
          records.delete(id);
        },
      };
      const s = new AuthService(
        validateConfig({
          authentication: {
            jwt: { secret: SECRET, refreshToken: { secret: REFRESH } },
            refreshTokenStore: store,
          },
        }),
      );
      const pair = await s.generateTokens({ sub: 'u1' });
      await expect(
        s.refreshTokens(pair.refreshToken!, () => {
          throw new Error('database unavailable');
        }),
      ).rejects.toThrow('database unavailable');
      expect(store.consume).not.toHaveBeenCalled();
      await expect(s.refreshTokens(pair.refreshToken!)).resolves.toMatchObject({
        accessToken: expect.any(String),
      });
    });

    it('rejects a transform that changes the refresh-token subject', async () => {
      const s = svc();
      const pair = await s.generateTokens({ sub: 'u1' });
      await expect(
        s.refreshTokens(pair.refreshToken!, () => ({ sub: 'u2' })),
      ).rejects.toBeInstanceOf(UnauthorizedException);
    });

    it('supports explicit refresh-token revocation with a configured store', async () => {
      const records = new Map<string, string>();
      const store = {
        store: (id: string, sub: string) => {
          records.set(id, sub);
        },
        consume: (id: string, sub: string) => records.get(id) === sub && !!records.delete(id),
        revoke: (id: string, sub: string) => {
          if (records.get(id) === sub) records.delete(id);
        },
      };
      const s = new AuthService(
        validateConfig({
          authentication: {
            jwt: { secret: SECRET, refreshToken: { secret: REFRESH } },
            refreshTokenStore: store,
          },
        }),
      );
      const pair = await s.generateTokens({ sub: 'u1' });
      await s.revokeRefreshToken(pair.refreshToken!);
      await expect(s.refreshTokens(pair.refreshToken!)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    });

    it('rejects access tokens, expired tokens and garbage', async () => {
      const s = svc();
      const { accessToken } = await s.generateTokens({ sub: 'u1' });
      const expired = jwt.sign({ sub: 'u1', token_use: 'refresh' }, REFRESH, { expiresIn: -5 });
      const wrongUse = jwt.sign({ sub: 'u1' }, REFRESH, { expiresIn: '1m' });
      for (const bad of [accessToken, expired, wrongUse, 'garbage']) {
        await expect(s.verifyRefreshToken(bad)).rejects.toBeInstanceOf(UnauthorizedException);
      }
    });

    it('needs jwt.refreshToken to be configured', async () => {
      await expect(service({ secret: SECRET }).verifyRefreshToken('x')).rejects.toThrow(
        'refreshToken must be configured',
      );
    });
  });

  it('exposes configuration flags', () => {
    const s = new AuthService(
      validateConfig({
        authentication: { globalGuard: true, jwt: { secret: SECRET } },
        authorization: { enabled: true },
      }),
    );
    expect(s.isGlobalAuthEnabled()).toBe(true);
    expect(s.isAuthorizationEnabled()).toBe(true);
    expect(s.getDefaultStrategy()).toBe('jwt');
  });
});
