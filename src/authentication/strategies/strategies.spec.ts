import { UnauthorizedException } from '@nestjs/common';
import { getProviderCredentials } from './common/identity';
import { JwtStrategy } from './jwt/jwt.strategy';
import { GoogleStrategy } from './google/google.strategy';
import { FacebookStrategy } from './facebook/facebook.strategy';
import { XStrategy } from './x/x.strategy';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const social = { enabled: true, clientId: 'id', clientSecret: 'secret', callbackURL: '/cb' };

/** Access tokens must carry a valid exp (Phase 12, F-JWT-01). */
const FUTURE_EXP = Math.floor(Date.now() / 1000) + 3600;

describe('JwtStrategy', () => {
  it('maps claims to the user and never lets a claim override the id', async () => {
    const strategy = new JwtStrategy({ secret: SECRET });
    expect(
      await strategy.validate({ sub: 'u1', id: 'evil', roles: ['a'], exp: FUTURE_EXP } as never),
    ).toEqual({
      sub: 'u1',
      exp: FUTURE_EXP,
      id: 'u1',
      roles: ['a'],
    });
  });

  it.each([[undefined], [{}], [{ sub: '' }], [{ sub: 5 }]])(
    'rejects payload %j',
    async (payload) => {
      await expect(
        new JwtStrategy({ secret: SECRET }).validate(payload as never),
      ).rejects.toBeInstanceOf(UnauthorizedException);
    },
  );

  it('refuses refresh tokens', async () => {
    await expect(
      new JwtStrategy({ secret: SECRET }).validate({ sub: 'u', token_use: 'refresh' }),
    ).rejects.toThrow('Refresh tokens');
  });

  it('uses the user resolver and rejects when it returns nothing', async () => {
    const resolve = jest.fn().mockResolvedValueOnce({ id: 'db-1' }).mockResolvedValueOnce(null);
    const strategy = new JwtStrategy({ secret: SECRET }, { resolve });
    await expect(strategy.validate({ sub: 'u', exp: FUTURE_EXP })).resolves.toEqual({ id: 'db-1' });
    await expect(strategy.validate({ sub: 'u', exp: FUTURE_EXP })).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('requires key material for the configured algorithm', () => {
    expect(() => new JwtStrategy({})).toThrow('secret');
    expect(() => new JwtStrategy({ algorithm: 'RS256' })).toThrow('publicKey or jwksUri');
  });
});

describe('social strategies', () => {
  const profile = {
    id: '123',
    displayName: 'Ada',
    emails: [{ value: 'ada@x.io' }],
    photos: [{ value: 'http://p' }],
  };

  it.each([
    ['google', () => new GoogleStrategy(social)],
    ['facebook', () => new FacebookStrategy(social)],
  ])(
    '%s builds a normalized identity and keeps tokens out of the serialized user',
    async (provider, build) => {
      const user = await (build() as any).validate('at', 'rt', profile);
      expect(user).toMatchObject({
        id: '123',
        email: 'ada@x.io',
        name: 'Ada',
        picture: 'http://p',
        provider,
      });
      // Phase 12: tokens are not enumerable (never serialized); read them explicitly.
      expect(JSON.stringify(user)).not.toMatch(/"(at|rt)"/);
      expect(getProviderCredentials(user)).toMatchObject({ accessToken: 'at', refreshToken: 'rt' });
      expect(user).not.toHaveProperty('accessToken');
    },
  );

  it('facebook accepts appId/appSecret', () => {
    expect(
      () => new FacebookStrategy({ enabled: true, appId: 'a', appSecret: 'b', callbackURL: '/cb' }),
    ).not.toThrow();
  });

  it('x maps the v2 profile', async () => {
    const user = await new XStrategy(social).validate('at', 'rt', {
      id: '9',
      username: 'ada',
      name: 'Ada L',
      profile_image_url: 'http://img',
    });
    expect(user).toMatchObject({
      id: '9',
      username: 'ada',
      name: 'Ada L',
      picture: 'http://img',
      provider: 'x',
    });
  });

  it('rejects disabled configurations and profiles without an id', async () => {
    expect(() => new GoogleStrategy({ ...social, enabled: false })).toThrow('not enabled');
    await expect((new GoogleStrategy(social) as any).validate('a', 'b', {})).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });
});
