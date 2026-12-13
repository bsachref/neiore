import { UnauthorizedException } from '@nestjs/common';
import { JwtStrategy } from './jwt.strategy';

const SECRET = 'k3y-s3cr3t-'.repeat(4);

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
