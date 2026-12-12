import Redis from 'ioredis';
import { Client, Pool } from 'pg';
import { spawn, spawnSync, ChildProcess } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes, randomUUID } from 'crypto';
import { RedisRefreshTokenStore } from './redis-refresh-token-store';
import { PostgresRefreshTokenStore, refreshTokenTableSql } from './postgres-refresh-token-store';

/**
 * Failure-injection tests (Phase 18): connections killed mid-flight, a Redis server killed with SIGKILL and restarted from
 * its append-only file, a Redis replica promoted (failover), PostgreSQL backends terminated during a burst. The invariant
 * everywhere: an interrupted operation may FAIL (the service then fails closed), but it must never produce a second
 * successful consume, a restored token, or a usable descendant of a revoked family.
 */
const REDIS_URL = process.env.AUTHX_TEST_REDIS_URL;
const PG_URL = process.env.AUTHX_TEST_PG_ADMIN_URL;
const HAVE_REDIS_SERVER = spawnSync('redis-server', ['--version']).status === 0;
const exp = (s = 300) => Math.floor(Date.now() / 1000) + s;
const id = () => randomUUID();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
jest.setTimeout(120_000);

const tryOp = async <T>(f: () => Promise<T>): Promise<T | undefined> => {
  try {
    return await f();
  } catch {
    return undefined; // an interrupted operation: the caller fails closed
  }
};

(REDIS_URL ? describe : describe.skip)('Redis: connection interruption', () => {
  it('killing the client connection during a 300-way race never yields two winners or a lost revocation', async () => {
    const prefix = `authx-rt-kill-${process.pid}-${Date.now()}`;
    const clients = [0, 1, 2].map(
      () => new Redis(REDIS_URL as string, { maxRetriesPerRequest: 1 }),
    );
    const killer = new Redis(REDIS_URL as string);
    const stores = clients.map((c) => new RedisRefreshTokenStore(c, { namespace: 'k', prefix }));
    const tok = id();
    const fam = id();
    await stores[0].store(tok, 'u', exp(), fam);
    const wins: boolean[] = [];
    const ops = Array.from({ length: 300 }, (_, i) =>
      (async () => {
        await sleep(i % 5);
        const r = await tryOp(() => stores[i % 3].consume(tok, 'u'));
        if (r !== undefined) wins.push(r);
      })(),
    );
    // Kill every client connection three times while the burst is running.
    const kills = (async () => {
      for (let k = 0; k < 3; k++) {
        await sleep(2);
        await killer
          .call('CLIENT', 'KILL', 'TYPE', 'normal', 'SKIPME', 'yes')
          .catch(() => undefined);
      }
    })();
    await Promise.all([...ops, kills]);
    expect(wins.filter(Boolean).length).toBeLessThanOrEqual(1);
    // After reconnect the token can never be consumed again, whatever happened above.
    const again = new Redis(REDIS_URL as string);
    const s = new RedisRefreshTokenStore(again, { namespace: 'k', prefix });
    await s.consume(tok, 'u'); // may be the first consume if every attempt was cut off
    expect(await s.consume(tok, 'u')).toBe(false);
    await s.revokeFamily(fam, 'u');
    const late = id();
    await s.store(late, 'u', exp(), fam);
    expect(await s.consume(late, 'u')).toBe(false);
    const keys = await again.keys(`${prefix}*`);
    if (keys.length) await again.del(...keys);
    await Promise.all([...clients, killer, again].map((c) => c.quit().catch(() => undefined)));
  });
});

const PORT_A = 6391;
const PORT_B = 6392;
(HAVE_REDIS_SERVER ? describe : describe.skip)('Redis: server crash and failover', () => {
  const procs: ChildProcess[] = [];
  const dirs: string[] = [];
  const start = (port: number, extra: string[], dir: string) => {
    const p = spawn(
      'redis-server',
      ['--port', String(port), '--dir', dir, '--save', '', ...extra],
      {
        stdio: 'ignore',
      },
    );
    procs.push(p);
    return p;
  };
  const connect = async (port: number) => {
    const c = new Redis(port, '127.0.0.1', { maxRetriesPerRequest: 3, retryStrategy: () => 100 });
    for (let i = 0; i < 50; i++) {
      try {
        await c.ping();
        return c;
      } catch {
        await sleep(100);
      }
    }
    throw new Error('redis did not start');
  };
  afterAll(() => {
    procs.forEach((p) => p.kill('SIGKILL'));
    dirs.forEach((d) => rmSync(d, { recursive: true, force: true }));
  });

  it('SIGKILL and restart from the append-only file keeps consumed tokens consumed and revoked families revoked', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'rt-aof-'));
    dirs.push(dir);
    const flags = ['--appendonly', 'yes', '--appendfsync', 'always'];
    let p = start(PORT_A, flags, dir);
    let c = await connect(PORT_A);
    let s = new RedisRefreshTokenStore(c, { namespace: 'aof' });
    const used = id();
    const revoked = id();
    const fam = id();
    await s.store(used, 'u', exp(), id());
    await s.store(revoked, 'u', exp(), fam);
    expect(await s.consume(used, 'u')).toBe(true);
    await s.revokeFamily(fam, 'u');
    p.kill('SIGKILL'); // process restart mid-life, no clean shutdown
    await sleep(300);
    await c.quit().catch(() => undefined);
    p = start(PORT_A, flags, dir);
    c = await connect(PORT_A);
    s = new RedisRefreshTokenStore(c, { namespace: 'aof' });
    expect(await s.consume(used, 'u')).toBe(false); // not restored
    expect(await s.consume(revoked, 'u')).toBe(false); // family stays revoked
    const late = id();
    await s.store(late, 'u', exp(), fam);
    expect(await s.consume(late, 'u')).toBe(false);
    await c.quit();
    p.kill('SIGKILL');
  });

  it('failover: after the replica is promoted, replicated state holds and the old token cannot be replayed', async () => {
    const dirA = mkdtempSync(join(tmpdir(), 'rt-pri-'));
    const dirB = mkdtempSync(join(tmpdir(), 'rt-rep-'));
    dirs.push(dirA, dirB);
    start(PORT_A, [], dirA);
    start(PORT_B, ['--replicaof', '127.0.0.1', String(PORT_A)], dirB);
    const a = await connect(PORT_A);
    const b = await connect(PORT_B);
    for (let i = 0; i < 100; i++) {
      const info = await b.info('replication');
      if (info.includes('master_link_status:up')) break;
      await sleep(100);
    }
    const sa = new RedisRefreshTokenStore(a, { namespace: 'fo' });
    const used = id();
    const fam = id();
    const inFam = id();
    await sa.store(used, 'u', exp(), id());
    await sa.store(inFam, 'u', exp(), fam);
    expect(await sa.consume(used, 'u')).toBe(true);
    await sa.revokeFamily(fam, 'u');
    // Wait until the replica has acknowledged (this is the durability step production must also take, see the doc).
    expect(await a.call('WAIT', 1, 2000)).toBe(1);
    // The primary dies; the replica is promoted.
    procs[procs.length - 2].kill('SIGKILL');
    await a.quit().catch(() => undefined);
    await b.call('REPLICAOF', 'NO', 'ONE');
    const sb = new RedisRefreshTokenStore(b, { namespace: 'fo' });
    expect(await sb.consume(used, 'u')).toBe(false);
    expect(await sb.consume(inFam, 'u')).toBe(false);
    const late = id();
    await sb.store(late, 'u', exp(), fam);
    expect(await sb.consume(late, 'u')).toBe(false);
    await b.quit();
  });
});

/** A pg Client that always has an error listener from construction (a backend we kill on purpose can fail it while connecting). */
class QuietClient extends Client {
  constructor(config?: ConstructorParameters<typeof Client>[0]) {
    super(config);
    this.on('error', () => undefined);
  }
}

const quietPool = (connectionString: string, max?: number): Pool => {
  const p = new Pool({ connectionString, max, Client: QuietClient });
  p.on('error', () => undefined); // a backend killed while idle in the pool
  return p;
};

(PG_URL ? describe : describe.skip)('PostgreSQL: connection interruption', () => {
  let name: string;
  let url: string;
  beforeAll(async () => {
    name = `authx_rtf_${randomBytes(5).toString('hex')}`;
    const root = new Client({ connectionString: PG_URL });
    await root.connect();
    await root.query(`CREATE DATABASE ${name}`);
    await root.end();
    const u = new URL(PG_URL as string);
    u.pathname = `/${name}`;
    url = u.toString();
    const p = quietPool(url);
    await p.query(refreshTokenTableSql());
    await p.end();
  });
  afterAll(async () => {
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
  });

  it('terminating backends during a burst never yields two winners or a usable descendant of a revoked family', async () => {
    const pools = [0, 1, 2].map(() => quietPool(url, 15));
    const stores = pools.map((p) => new PostgresRefreshTokenStore(p, { tenantId: 'f' }));
    const admin = new Client({ connectionString: PG_URL });
    await admin.connect();
    const tok = id();
    const fam = id();
    await stores[0].store(tok, 'u', exp(), fam);
    const wins: boolean[] = [];
    const children: string[] = [];
    const rotate = async (i: number) => {
      await sleep(i % 7);
      const s = stores[i % 3];
      const ok = await tryOp(() => s.consume(tok, 'u'));
      if (ok === undefined) return;
      wins.push(ok);
      if (ok) {
        const child = id();
        if ((await tryOp(() => s.store(child, 'u', exp(), fam))) !== undefined)
          children.push(child);
      } else {
        await tryOp(() => s.revokeFamily(fam, 'u'));
      }
    };
    const killer = (async () => {
      for (let k = 0; k < 6; k++) {
        await sleep(3);
        await admin.query(
          `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
          [name],
        );
      }
    })();
    await Promise.all([...Array.from({ length: 200 }, (_, i) => rotate(i)), killer]);
    expect(wins.filter(Boolean).length).toBeLessThanOrEqual(1);
    // Settle: finish the reuse reaction, then no child may be usable.
    const calm = new PostgresRefreshTokenStore(quietPool(url), { tenantId: 'f' });
    await calm.revokeFamily(fam, 'u');
    for (const c of children) expect(await calm.consume(c, 'u')).toBe(false);
    expect(await calm.consume(tok, 'u')).toBe(false);
    await admin.end();
    await Promise.all(pools.map((p) => p.end().catch(() => undefined)));
  });

  it('a "process restart" between consume and store leaves the parent consumed and no child: the user must sign in again', async () => {
    const p1 = quietPool(url);
    const s1 = new PostgresRefreshTokenStore(p1, { tenantId: 'r' });
    const tok = id();
    await s1.store(tok, 'u', exp(), 'fr');
    expect(await s1.consume(tok, 'u')).toBe(true);
    await p1.end(); // the instance dies before storing the child
    const p2 = quietPool(url);
    const s2 = new PostgresRefreshTokenStore(p2, { tenantId: 'r' });
    expect(await s2.consume(tok, 'u')).toBe(false);
    await p2.end();
  });
});
