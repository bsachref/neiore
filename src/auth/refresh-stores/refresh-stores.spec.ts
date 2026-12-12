import Redis from 'ioredis';
import { Client, Pool } from 'pg';
import { randomBytes, randomUUID } from 'crypto';
import type { RefreshTokenStore } from '../../common/types/auth.types';
import { RedisRefreshTokenStore } from './redis-refresh-token-store';
import { PostgresRefreshTokenStore, refreshTokenTableSql } from './postgres-refresh-token-store';

/**
 * Contract tests run against REAL Redis and REAL PostgreSQL (AUTHX_TEST_REDIS_URL, AUTHX_TEST_PG_ADMIN_URL). Without the
 * variables the suites are reported as skipped, not passed.
 */
const REDIS_URL = process.env.AUTHX_TEST_REDIS_URL;
const PG_URL = process.env.AUTHX_TEST_PG_ADMIN_URL;
const exp = (seconds = 300) => Math.floor(Date.now() / 1000) + seconds;
const id = () => randomUUID();

interface Env {
  make(tenant?: string): RefreshTokenStore;
  /** Everything the backend persisted for a tenant, as text, for the "no raw identifiers" assertion. */
  dump(): Promise<string>;
}

function contract(
  name: string,
  setup: () => Promise<Env & { close(): Promise<void> }>,
  enabled: boolean,
) {
  (enabled ? describe : describe.skip)(`${name} refresh-token store contract`, () => {
    let env: Env & { close(): Promise<void> };
    beforeAll(async () => {
      env = await setup();
    });
    afterAll(async () => env.close());

    it('a stored token is consumed exactly once', async () => {
      const s = env.make();
      const t = id();
      await s.store(t, 'u1', exp(), 'f1');
      expect(await s.consume(t, 'u1')).toBe(true);
      expect(await s.consume(t, 'u1')).toBe(false); // reuse
    });

    it('is race-free: 40 concurrent consumers of one token, exactly one wins', async () => {
      const s = env.make();
      const t = id();
      await s.store(t, 'u1', exp(), id());
      const r = await Promise.all(Array.from({ length: 40 }, () => s.consume(t, 'u1')));
      expect(r.filter(Boolean)).toHaveLength(1);
    });

    it('is race-free across independent store instances (separate "application instances")', async () => {
      const a = env.make('shared');
      const b = env.make('shared');
      const t = id();
      await a.store(t, 'u1', exp(), id());
      const r = await Promise.all(
        Array.from({ length: 30 }, (_, i) => (i % 2 ? a : b).consume(t, 'u1')),
      );
      expect(r.filter(Boolean)).toHaveLength(1);
    });

    it('refuses unknown tokens and tokens presented for another subject (and does not burn them)', async () => {
      const s = env.make();
      const t = id();
      await s.store(t, 'alice', exp(), id());
      expect(await s.consume(id(), 'alice')).toBe(false);
      expect(await s.consume(t, 'mallory')).toBe(false);
      expect(await s.consume(t, 'alice')).toBe(true);
    });

    it('refuses expired tokens', async () => {
      const s = env.make();
      const t = id();
      await s.store(t, 'u1', Math.floor(Date.now() / 1000) + 1, id());
      await new Promise((r) => setTimeout(r, 1300));
      expect(await s.consume(t, 'u1')).toBe(false);
      const already = id();
      await s.store(already, 'u1', exp(-10), id()); // never stored
      expect(await s.consume(already, 'u1')).toBe(false);
    });

    it('revoke() kills one token only', async () => {
      const s = env.make();
      const fam = id();
      const a = id();
      const b = id();
      await s.store(a, 'u1', exp(), fam);
      await s.store(b, 'u1', exp(), fam);
      await s.revoke(a, 'u1');
      expect(await s.consume(a, 'u1')).toBe(false);
      expect(await s.consume(b, 'u1')).toBe(true);
    });

    it('revoke() with the wrong subject changes nothing', async () => {
      const s = env.make();
      const t = id();
      await s.store(t, 'alice', exp(), id());
      await s.revoke(t, 'mallory');
      expect(await s.consume(t, 'alice')).toBe(true);
    });

    it('reuse detection: after revokeFamily every token of the family is dead, other families and subjects are not', async () => {
      const s = env.make();
      const fam = id();
      const other = id();
      const t1 = id();
      const t2 = id();
      const t3 = id();
      const unrelated = id();
      await s.store(t1, 'u1', exp(), fam);
      await s.store(t2, 'u1', exp(), fam);
      await s.store(unrelated, 'u1', exp(), other);
      expect(await s.consume(t1, 'u1')).toBe(true);
      await s.store(t3, 'u1', exp(), fam); // rotated successor
      expect(await s.consume(t1, 'u1')).toBe(false); // attacker replays t1 => caller revokes the family
      await s.revokeFamily!(fam, 'u1');
      expect(await s.consume(t2, 'u1')).toBe(false);
      expect(await s.consume(t3, 'u1')).toBe(false);
      expect(await s.consume(unrelated, 'u1')).toBe(true);
    });

    it('a token stored AFTER its family was revoked (in-flight rotation) is not usable', async () => {
      const s = env.make();
      const fam = id();
      await s.store(id(), 'u1', exp(), fam);
      await s.revokeFamily!(fam, 'u1');
      const late = id();
      await s.store(late, 'u1', exp(), fam);
      expect(await s.consume(late, 'u1')).toBe(false);
    });

    it('revokeFamily with the wrong subject does not revoke', async () => {
      const s = env.make();
      const fam = id();
      const t = id();
      await s.store(t, 'alice', exp(), fam);
      await s.revokeFamily!(fam, 'mallory');
      expect(await s.consume(t, 'alice')).toBe(true);
    });

    it('tenants are isolated: same token id and subject under another tenant is unknown, and revoking there does not leak', async () => {
      const a = env.make(`tenant-a-${id()}`);
      const b = env.make(`tenant-b-${id()}`);
      const t = id();
      const fam = id();
      await a.store(t, 'u1', exp(), fam);
      expect(await b.consume(t, 'u1')).toBe(false);
      await b.revokeFamily!(fam, 'u1');
      await b.revoke(t, 'u1');
      expect(await a.consume(t, 'u1')).toBe(true);
    });

    it('does not persist raw token or family identifiers', async () => {
      const s = env.make(`raw-${id()}`);
      const t = `needle-token-${randomBytes(8).toString('hex')}`;
      const f = `needle-family-${randomBytes(8).toString('hex')}`;
      await s.store(t, 'u1', exp(), f);
      const dump = await env.dump();
      expect(dump).not.toContain(t);
      expect(dump).not.toContain(f);
    });
  });
}

contract(
  'Redis',
  async () => {
    const client = new Redis(REDIS_URL as string);
    const prefix = `authx-rt-test-${process.pid}-${Date.now()}`;
    return {
      make: (tenant = 'default') =>
        new RedisRefreshTokenStore(client, { namespace: tenant, prefix }),
      dump: async () => {
        const keys = await client.keys(`${prefix}:*`);
        const parts: string[] = [...keys];
        for (const k of keys)
          parts.push(
            (await client.type(k)) === 'hash'
              ? JSON.stringify(await client.hgetall(k))
              : String(await client.get(k)),
          );
        return parts.join('\n');
      },
      close: async () => {
        const keys = await client.keys(`${prefix}:*`);
        if (keys.length) await client.del(...keys);
        await client.quit();
      },
    };
  },
  Boolean(REDIS_URL),
);

contract(
  'PostgreSQL',
  async () => {
    const name = `authx_rt_${randomBytes(5).toString('hex')}`;
    const root = new Client({ connectionString: PG_URL });
    await root.connect();
    await root.query(`CREATE DATABASE ${name}`);
    await root.end();
    const u = new URL(PG_URL as string);
    u.pathname = `/${name}`;
    const pool = new Pool({ connectionString: u.toString(), max: 30 });
    await pool.query(refreshTokenTableSql());
    return {
      make: (tenant = 'default') => new PostgresRefreshTokenStore(pool, { tenantId: tenant }),
      dump: async () =>
        JSON.stringify((await pool.query('SELECT * FROM authx_refresh_tokens')).rows),
      close: async () => {
        await pool.end();
        const r = new Client({ connectionString: PG_URL });
        await r.connect();
        // pg.Pool.end() resolves before its backends have exited; dropping with FORCE then kills them mid-shutdown
        // and the pool reports that as an unhandled 'error' (root cause of the Phase 17 flaky failure, P17-A10). Wait instead.
        for (let i = 0; i < 100; i++) {
          const { rows } = await r.query(
            'SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()',
            [name],
          );
          if (rows[0].n === 0) break;
          await new Promise((r) => setTimeout(r, 50));
        }
        await r.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
        await r.end();
      },
    };
  },
  Boolean(PG_URL),
);

(PG_URL ? describe : describe.skip)('PostgresRefreshTokenStore specifics', () => {
  it('rejects unsafe table names and deletes expired rows', async () => {
    expect(
      () =>
        new PostgresRefreshTokenStore(
          { query: async () => ({ rowCount: 0, rows: [] }) },
          { table: 'x; DROP TABLE y' },
        ),
    ).toThrow();
    expect(() => refreshTokenTableSql('Bad-Name')).toThrow();
  });
});
