import { ServiceUnavailableException, UnauthorizedException } from '@nestjs/common';
import { AuthService } from './auth/auth.service';
import { validateConfig } from './config/configuration';
import { RefreshTokenStore } from './common/types/auth.types';

const SECRET = 'k3y-s3cr3t-'.repeat(4);
const REFRESH = 'r3fr3sh-s3cr3t-'.repeat(3);
const tick = () => new Promise<void>((r) => setImmediate(r));

/** Async store whose consume() is atomic (single-threaded check-and-delete), like a Lua script. */
class AtomicStore implements RefreshTokenStore {
  live = new Map<string, { sub: string; fid?: string }>();
  familiesRevoked: string[] = [];
  async store(id: string, sub: string, _e: number, fid?: string) {
    await tick();
    this.live.set(id, { sub, fid });
  }
  async consume(id: string, sub: string) {
    await tick();
    const rec = this.live.get(id);
    if (!rec || rec.sub !== sub) return false;
    this.live.delete(id);
    return true;
  }
  async revoke(id: string) {
    this.live.delete(id);
  }
  async revokeFamily(fid: string) {
    this.familiesRevoked.push(fid);
    for (const [id, v] of this.live) if (v.fid === fid) this.live.delete(id);
  }
}

const make = (store?: RefreshTokenStore, extra: object = {}) =>
  new AuthService(
    validateConfig({
      authentication: {
        jwt: { secret: SECRET, refreshToken: { secret: REFRESH } },
        refreshTokenStore: store,
        ...extra,
      },
    }),
  );

describe('refresh rotation: concurrency and replay', () => {
  it('two simultaneous refreshes of one token: at most one succeeds, and the family is revoked', async () => {
    const store = new AtomicStore();
    const service = make(store);
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    const results = await Promise.allSettled([
      service.refreshTokens(refreshToken!),
      service.refreshTokens(refreshToken!),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    expect(store.familiesRevoked.length).toBeGreaterThanOrEqual(1);
    // Replay-after-theft: nothing from this family remains usable.
    expect(store.live.size).toBe(0);
  });

  it('rejects a token whose store record belongs to another subject', async () => {
    const store = new AtomicStore();
    const service = make(store);
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    const [id] = [...store.live.keys()];
    store.live.set(id, { sub: 'someone-else' });
    await expect(service.refreshTokens(refreshToken!)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('rejects an unknown (never stored) token id', async () => {
    const store = new AtomicStore();
    const service = make(store);
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    store.live.clear();
    await expect(service.refreshTokens(refreshToken!)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });
});

describe('refresh rotation: store failure fails closed', () => {
  it('returns no tokens, leaves no orphan replacement, and hides store details', async () => {
    const store = new AtomicStore();
    const service = make(store);
    const { refreshToken } = await service.generateTokens({ sub: 'u1' });
    const before = new Set(store.live.keys());
    jest
      .spyOn(store, 'consume')
      .mockRejectedValueOnce(new Error('pg: connection refused 10.0.0.5'));
    const err = await service.refreshTokens(refreshToken!).catch((e) => e);
    expect(err).toBeInstanceOf(ServiceUnavailableException);
    expect(String(err.message)).not.toMatch(/10\.0\.0\.5|pg:/);
    expect(new Set(store.live.keys())).toEqual(before); // replacement was discarded
  });
});

describe('refresh rotation mode is explicit', () => {
  it('reports single-use only when a persistent store is configured', () => {
    expect(make(new AtomicStore()).refreshRotationMode).toBe('single-use');
    expect(make(undefined).refreshRotationMode).toBe('stateless');
  });
});

describe('production configuration for refresh tokens', () => {
  const original = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = original;
  });
  const cfg = (auth: object) =>
    validateConfig({
      authentication: {
        jwt: { secret: SECRET, issuer: 'i', audience: 'a', refreshToken: { secret: REFRESH } },
        ...auth,
      },
    });

  it('requires a store for refresh tokens, unless stateless is explicitly accepted', () => {
    process.env.NODE_ENV = 'production';
    expect(() => cfg({})).toThrow(/refreshTokenStore/);
    expect(() => cfg({ allowStatelessRefresh: true })).not.toThrow();
    expect(() => cfg({ refreshTokenStore: new AtomicStore() })).not.toThrow();
  });

  it('requires revokeFamily on store instances', () => {
    process.env.NODE_ENV = 'production';
    const noFamily = {
      store: async () => undefined,
      consume: async () => true,
      revoke: async () => undefined,
    };
    expect(() => cfg({ refreshTokenStore: noFamily })).toThrow(/revokeFamily/);
  });

  it('does not change behaviour outside production', () => {
    process.env.NODE_ENV = 'test';
    expect(() => cfg({})).not.toThrow();
  });
});
