import * as jwt from 'jsonwebtoken';
import { UnauthorizedException } from '@nestjs/common';
import { AbilityBuilder, createMongoAbility } from '@casl/ability';
import { ModuleRef } from '@nestjs/core';
import { AuthService } from './auth/auth.service';
import { AuthorizationService } from './authorization/authorization.service';
import { validateConfig } from './config/configuration';
import { claimList } from './common/utils/claims.util';
import { parseDurationSeconds } from './common/utils/duration.util';
import { buildOAuthIdentity, fetchJsonProfile } from './authentication/strategies/common/identity';
import { RefreshTokenStore } from './common/types/auth.types';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const REFRESH = 'r3fr-t0k3n-'.repeat(4);

describe('F-02 role/permission claim normalization', () => {
  it('never turns a string claim into a substring match', async () => {
    expect(claimList('administrator').includes('admin')).toBe(false);
    expect(claimList('admin')).toEqual(['admin']);
    expect(claimList(['a', 1, null, 'b'])).toEqual(['a', 'b']);
    expect(claimList({ admin: true })).toEqual([]);
    expect(claimList(undefined)).toEqual([]);
  });

  it('denies @Authorize role/permission rules for string claims that merely contain the value', async () => {
    const service = new AuthorizationService(validateConfig({}), {} as ModuleRef);
    const ctx = { user: { id: 'u' }, request: {}, resource: null };
    const user = { roles: 'administrator', permissions: 'articles:write-all' };
    expect(await service.evaluateRule(user, { role: 'admin' }, ctx)).toBe(false);
    expect(await service.evaluateRule(user, { permission: 'articles:write' }, ctx)).toBe(false);
    expect(await service.evaluateRule({ roles: 'admin' }, { role: 'admin' }, ctx)).toBe(true);
  });
});

describe('F-05 refresh sessions', () => {
  class MemoryStore implements RefreshTokenStore {
    live = new Map<string, { sub: string; fid?: string }>();
    familiesRevoked: string[] = [];
    store(id: string, sub: string, _exp: number, fid?: string) {
      this.live.set(id, { sub, fid });
    }
    consume(id: string) {
      return this.live.delete(id);
    }
    revoke(id: string) {
      this.live.delete(id);
    }
    revokeFamily(fid: string) {
      this.familiesRevoked.push(fid);
      for (const [id, v] of this.live) if (v.fid === fid) this.live.delete(id);
    }
  }
  const make = (store?: RefreshTokenStore, refreshToken: object = {}) =>
    new AuthService(
      validateConfig({
        authentication: {
          jwt: { secret: SECRET, refreshToken: { secret: REFRESH, ...refreshToken } },
          refreshTokenStore: store,
        },
      }),
    );

  it('never extends a session past its absolute lifetime across rotations', async () => {
    const service = make(undefined, { expiresIn: '1h', absoluteExpiresIn: '2h' });
    const first = await service.generateTokens({ sub: 'u1' });
    const sessionExp = (jwt.decode(first.refreshToken!) as jwt.JwtPayload).session_exp as number;
    let token = first.refreshToken!;
    for (let i = 0; i < 3; i++) {
      token = (await service.refreshTokens(token)).refreshToken!;
      const claims = jwt.decode(token) as jwt.JwtPayload;
      expect(claims.session_exp).toBe(sessionExp); // unchanged by rotation
      expect(claims.exp).toBeLessThanOrEqual(sessionExp);
    }
  });

  it('caps the refresh token at the session end when it is closer than the idle lifetime', async () => {
    const service = make(undefined, { expiresIn: '7d', absoluteExpiresIn: '1h' });
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    const claims = jwt.decode(refreshToken!) as jwt.JwtPayload;
    expect(claims.exp).toBe(claims.session_exp);
  });

  it('refuses a refresh token once the absolute session has passed', async () => {
    jest.useFakeTimers({ now: Date.now() });
    try {
      const service = make(undefined, { expiresIn: '1h', absoluteExpiresIn: '2h' });
      let { refreshToken } = await service.generateTokens({ sub: 'u1' });
      jest.setSystemTime(Date.now() + 50 * 60_000);
      refreshToken = (await service.refreshTokens(refreshToken!)).refreshToken;
      jest.setSystemTime(Date.now() + 50 * 60_000);
      refreshToken = (await service.refreshTokens(refreshToken!)).refreshToken;
      jest.setSystemTime(Date.now() + 50 * 60_000); // 2h30 after login
      await expect(service.refreshTokens(refreshToken!)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    } finally {
      jest.useRealTimers();
    }
  });

  it('treats reuse of a consumed token as theft: revokes the family and the freshly issued pair', async () => {
    const store = new MemoryStore();
    const service = make(store);
    const first = await service.generateTokens({ sub: 'u1' });
    const second = await service.refreshTokens(first.refreshToken!);
    expect(store.live.size).toBe(1);
    await expect(service.refreshTokens(first.refreshToken!)).rejects.toThrow('already been used');
    expect(store.familiesRevoked).toHaveLength(1);
    // the legitimate rotated token is dead too: the attacker or the user must log in again
    await expect(service.refreshTokens(second.refreshToken!)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(store.live.size).toBe(0);
  });

  it('does not burn the caller token when issuing fails', async () => {
    const store = new MemoryStore();
    const service = make(store);
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    const failing = jest
      .spyOn(store, 'store')
      .mockImplementationOnce(() => Promise.reject(new Error('db down')));
    await expect(service.refreshTokens(refreshToken!)).rejects.toThrow('db down');
    failing.mockRestore();
    await expect(service.refreshTokens(refreshToken!)).resolves.toHaveProperty('accessToken');
  });

  it('keeps session bookkeeping claims out of caller payloads', async () => {
    const service = make();
    const { refreshToken } = await service.generateTokens({
      sub: 'u1',
      fid: 'attacker-family',
      session_exp: 9_999_999_999,
    });
    const claims = jwt.decode(refreshToken!) as jwt.JwtPayload;
    expect(claims.fid).not.toBe('attacker-family');
    expect(claims.session_exp).toBeLessThan(9_999_999_999);
  });
});

describe('duration parsing', () => {
  it('accepts seconds and unit strings and rejects ambiguous input', () => {
    expect(parseDurationSeconds('15m')).toBe(900);
    expect(parseDurationSeconds('7d')).toBe(604_800);
    expect(parseDurationSeconds(60)).toBe(60);
    expect(() => parseDurationSeconds('60')).toThrow('not supported');
    expect(() => parseDurationSeconds(-1)).toThrow();
  });
});

describe('F-08 ability cache is per user', () => {
  it('does not return the first user ability for another user in the same request', async () => {
    const factory = {
      createForUser: (user: { id: string }) => {
        const { can, build } = new AbilityBuilder(createMongoAbility);
        if (user.id === 'admin') can('manage', 'all');
        return build();
      },
    };
    const service = new AuthorizationService(
      validateConfig({ authorization: { enabled: true, abilityFactory: factory } }),
      {} as ModuleRef,
    );
    await service.onModuleInit();
    const request = {};
    const admin = { id: 'admin' };
    const guest = { id: 'guest' };
    expect(await service.can(admin, 'delete', 'Article', { request })).toBe(true);
    expect(await service.can(guest, 'delete', 'Article', { request })).toBe(false);
    // same user object in the same request is still served from the cache
    const spy = jest.spyOn(factory, 'createForUser');
    await service.can(admin, 'read', 'Article', { request });
    expect(spy).not.toHaveBeenCalled();
  });
});

describe('F-06 emailVerified', () => {
  it('is true only when the provider asserts it', () => {
    const base = { id: '1', emails: [{ value: 'a@x.io' }] };
    expect(buildOAuthIdentity('p', base, {}).emailVerified).toBe(false);
    expect(buildOAuthIdentity('p', { ...base, email_verified: true }, {}).emailVerified).toBe(true);
    expect(buildOAuthIdentity('p', { ...base, email_verified: 'false' }, {}).emailVerified).toBe(
      false,
    );
    expect(
      buildOAuthIdentity('p', { id: '1', emails: [{ value: 'a@x.io', verified: true }] }, {})
        .emailVerified,
    ).toBe(true);
    expect(buildOAuthIdentity('p', { id: '1' }, {}).emailVerified).toBe(false);
  });
});

describe('F-10 profile fetching', () => {
  const original = global.fetch;
  afterEach(() => (global.fetch = original));

  it('refuses redirects and oversized responses', async () => {
    const calls: RequestInit[] = [];
    global.fetch = jest.fn(async (_u: unknown, init: RequestInit) => {
      calls.push(init);
      return {
        ok: true,
        headers: { get: () => String(5_000_000) },
        text: async () => '{}',
      } as never;
    }) as never;
    await expect(fetchJsonProfile('https://p/me', 't')).rejects.toThrow('too large');
    expect(calls[0].redirect).toBe('error');
    expect(calls[0].signal).toBeDefined();
  });
});
