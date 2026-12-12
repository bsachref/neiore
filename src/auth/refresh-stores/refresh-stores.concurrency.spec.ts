import Redis from 'ioredis';
import { Client, Pool } from 'pg';
import { randomBytes, randomUUID } from 'crypto';
import { RedisRefreshTokenStore } from './redis-refresh-token-store';
import { PostgresRefreshTokenStore, refreshTokenTableSql } from './postgres-refresh-token-store';
import type { RefreshTokenStore } from '../../common/types/auth.types';

/**
 * Phase 18 concurrency and invariant tests against REAL Redis and REAL PostgreSQL, using independent connections
 * (separate pools / clients stand in for separate application instances). Without the environment variables the suites
 * are skipped, not passed.
 */
const REDIS_URL = process.env.AUTHX_TEST_REDIS_URL;
const PG_URL = process.env.AUTHX_TEST_PG_ADMIN_URL;
const exp = (s = 300) => Math.floor(Date.now() / 1000) + s;
const id = () => randomUUID();
jest.setTimeout(120_000);

interface Env {
  /** Three independent "instances" sharing one backend. */
  instances: RefreshTokenStore[];
  make(tenant: string, instance?: number): RefreshTokenStore;
  close(): Promise<void>;
}

function invariants(name: string, setup: () => Promise<Env>, enabled: boolean) {
  (enabled ? describe : describe.skip)(
    `${name}: refresh-token invariants under concurrency`,
    () => {
      let env: Env;
      beforeAll(async () => {
        env = await setup();
      });
      afterAll(async () => env.close());
      const inst = (i: number) =>
        env.instances[i % env.instances.length] as Required<RefreshTokenStore>;

      it('100 simultaneous consume attempts on one token: exactly one wins, across instances', async () => {
        const t = id();
        await inst(0).store(t, 'u', exp(), 'f-100');
        const r = await Promise.all(Array.from({ length: 100 }, (_, i) => inst(i).consume(t, 'u')));
        expect(r.filter(Boolean)).toHaveLength(1);
        expect(await inst(1).consume(t, 'u')).toBe(false);
      });

      it('100 simultaneous refresh rotations of one token yield exactly one valid descendant', async () => {
        const t = id();
        const fam = id();
        await inst(0).store(t, 'u', exp(), fam);
        const children: string[] = [];
        const rotate = async (i: number) => {
          if (await inst(i).consume(t, 'u')) {
            const child = id();
            await inst(i).store(child, 'u', exp(), fam);
            children.push(child);
          } else {
            await inst(i).revokeFamily(fam, 'u'); // the service's reuse reaction
          }
        };
        await Promise.all(Array.from({ length: 100 }, (_, i) => rotate(i)));
        expect(children).toHaveLength(1);
        // Reuse was detected by the 99 losers, so the family is revoked: the one child must not be usable.
        expect(await inst(2).consume(children[0], 'u')).toBe(false);
      });

      it('store racing revokeFamily never leaves a usable descendant (200 rounds)', async () => {
        let leaked = 0;
        for (let round = 0; round < 200; round++) {
          const fam = id();
          const old = id();
          const child = id();
          await inst(0).store(old, 'u', exp(), fam);
          await inst(0).consume(old, 'u');
          await Promise.all([
            inst(1).revokeFamily(fam, 'u'),
            inst(2).store(child, 'u', exp(), fam),
          ]);
          if (await inst(0).consume(child, 'u')) leaked++;
        }
        expect(leaked).toBe(0);
      });

      it("consume racing revokeFamily: a consumed token's descendant stored afterwards is dead", async () => {
        let leaked = 0;
        for (let round = 0; round < 100; round++) {
          const fam = id();
          const tok = id();
          const child = id();
          await inst(0).store(tok, 'u', exp(), fam);
          await Promise.all([
            inst(1).revokeFamily(fam, 'u'),
            (async () => {
              if (await inst(2).consume(tok, 'u')) await inst(2).store(child, 'u', exp(), fam);
            })(),
          ]);
          if (await inst(0).consume(child, 'u')) leaked++;
        }
        expect(leaked).toBe(0);
      });

      it('revoking a family that has no tokens yet still blocks tokens stored later', async () => {
        const fam = id();
        const t = id();
        await inst(0).revokeFamily(fam, 'u');
        await inst(1).store(t, 'u', exp(), fam);
        expect(await inst(2).consume(t, 'u')).toBe(false);
      });

      it('a duplicate token id never restores a consumed token and never extends a revoked one', async () => {
        const t = id();
        await inst(0).store(t, 'u', exp(), 'fd');
        expect(await inst(0).consume(t, 'u')).toBe(true);
        await Promise.resolve(inst(1).store(t, 'u', exp(), 'fd')).catch(() => undefined); // rejecting is allowed
        expect(await inst(2).consume(t, 'u')).toBe(false);
        // ...also with a different family or subject
        await Promise.resolve(inst(1).store(t, 'u', exp(), 'other-family')).catch(() => undefined);
        await Promise.resolve(inst(1).store(t, 'u2', exp(), 'fd')).catch(() => undefined);
        expect(await inst(2).consume(t, 'u')).toBe(false);
        expect(await inst(2).consume(t, 'u2')).toBe(false);
      });

      it('concurrent duplicate inserts of one id: at most one record, consumable once', async () => {
        const t = id();
        await Promise.all(
          Array.from({ length: 30 }, (_, i) =>
            Promise.resolve(inst(i).store(t, 'u', exp(), 'fx')).catch(() => undefined),
          ),
        );
        const r = await Promise.all(Array.from({ length: 30 }, (_, i) => inst(i).consume(t, 'u')));
        expect(r.filter(Boolean)).toHaveLength(1);
      });

      it('repeated family revocation is idempotent and never un-revokes', async () => {
        const fam = id();
        const t = id();
        await inst(0).store(t, 'u', exp(), fam);
        await Promise.all(Array.from({ length: 20 }, (_, i) => inst(i).revokeFamily(fam, 'u')));
        await inst(0).revokeFamily(fam, 'u');
        expect(await inst(1).consume(t, 'u')).toBe(false);
        await inst(2).store(id(), 'u', exp(), fam);
      });

      it('a revoked family cannot be revived by another subject revoking or storing under the same family id', async () => {
        const fam = id();
        const t = id();
        await inst(0).store(t, 'u', exp(), fam);
        await inst(0).revokeFamily(fam, 'u');
        await Promise.resolve(inst(1).revokeFamily(fam, 'attacker')).catch(() => undefined);
        await Promise.resolve(inst(1).store(id(), 'attacker', exp(), fam)).catch(() => undefined);
        const late = id();
        await inst(2).store(late, 'u', exp(), fam);
        expect(await inst(0).consume(t, 'u')).toBe(false);
        expect(await inst(0).consume(late, 'u')).toBe(false);
      });

      it('expired tokens and expired-family operations are refused and harmless', async () => {
        const t = id();
        await inst(0).store(t, 'u', exp(-5), 'fe'); // already expired: nothing stored
        expect(await inst(0).consume(t, 'u')).toBe(false);
        const short = id();
        await inst(0).store(short, 'u', exp(2), 'fe2');
        await new Promise((r) => setTimeout(r, 2500));
        expect(await inst(1).consume(short, 'u')).toBe(false);
        await inst(1).revokeFamily('fe2', 'u'); // must not throw
      });
    },
  );
}

invariants(
  'Redis',
  async () => {
    const clients = [0, 1, 2].map(() => new Redis(REDIS_URL as string));
    const prefix = `authx-rt-conc-${process.pid}-${Date.now()}`;
    const mk = (tenant: string, i = 0) =>
      new RedisRefreshTokenStore(clients[i % 3], { namespace: tenant, prefix });
    return {
      instances: [0, 1, 2].map((i) => mk('t', i)),
      make: mk,
      close: async () => {
        const keys = await clients[0].keys(`${prefix}*`);
        if (keys.length) await clients[0].del(...keys);
        await Promise.all(clients.map((c) => c.quit()));
      },
    };
  },
  Boolean(REDIS_URL),
);

invariants(
  'PostgreSQL',
  async () => {
    const name = `authx_rtc_${randomBytes(5).toString('hex')}`;
    const root = new Client({ connectionString: PG_URL });
    await root.connect();
    await root.query(`CREATE DATABASE ${name}`);
    await root.end();
    const u = new URL(PG_URL as string);
    u.pathname = `/${name}`;
    const pools = [0, 1, 2].map(() => new Pool({ connectionString: u.toString(), max: 20 }));
    await pools[0].query(refreshTokenTableSql());
    const mk = (tenant: string, i = 0) =>
      new PostgresRefreshTokenStore(pools[i % 3], { tenantId: tenant });
    return {
      instances: [0, 1, 2].map((i) => mk('t', i)),
      make: mk,
      close: async () => {
        await Promise.all(pools.map((p) => p.end()));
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
