import Redis, { Cluster } from 'ioredis';
import { spawn, spawnSync, ChildProcess } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomUUID } from 'crypto';
import { RedisRefreshTokenStore } from './redis-refresh-token-store';

/**
 * Real Redis Cluster (3 masters spawned locally): proves the hash-tag design, i.e. that the multi-key store script and the
 * consume script (which derives the family marker key itself) are accepted by a cluster and keep their guarantees.
 */
const HAVE =
  spawnSync('redis-server', ['--version']).status === 0 &&
  spawnSync('redis-cli', ['--version']).status === 0;
const PORTS = [7101, 7102, 7103];
const exp = () => Math.floor(Date.now() / 1000) + 300;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
jest.setTimeout(120_000);

(HAVE ? describe : describe.skip)('Redis Cluster', () => {
  const procs: ChildProcess[] = [];
  const dirs: string[] = [];
  let cluster: Cluster;
  beforeAll(async () => {
    for (const port of PORTS) {
      const dir = mkdtempSync(join(tmpdir(), `rt-cl-${port}-`));
      dirs.push(dir);
      procs.push(
        spawn(
          'redis-server',
          [
            '--port',
            String(port),
            '--cluster-enabled',
            'yes',
            '--cluster-config-file',
            join(dir, 'nodes.conf'),
            '--dir',
            dir,
            '--save',
            '',
            '--appendonly',
            'no',
            '--cluster-node-timeout',
            '5000',
          ],
          { stdio: 'ignore' },
        ),
      );
    }
    await sleep(1000);
    const r = spawnSync(
      'redis-cli',
      [
        '--cluster',
        'create',
        ...PORTS.map((p) => `127.0.0.1:${p}`),
        '--cluster-replicas',
        '0',
        '--cluster-yes',
      ],
      { encoding: 'utf8' },
    );
    if (r.status !== 0) throw new Error(`cluster create failed: ${r.stdout}${r.stderr}`);
    cluster = new Redis.Cluster(PORTS.map((port) => ({ host: '127.0.0.1', port })));
    for (let i = 0; i < 50; i++) {
      try {
        await cluster.set('{probe}x', '1');
        break;
      } catch {
        await sleep(200);
      }
    }
  });
  afterAll(async () => {
    await cluster?.quit().catch(() => undefined);
    procs.forEach((p) => p.kill('SIGKILL'));
    dirs.forEach((d) => rmSync(d, { recursive: true, force: true }));
  });

  it('store/consume/revoke work, 100 concurrent consumes have one winner, revocation holds', async () => {
    const s = new RedisRefreshTokenStore(
      cluster as unknown as ConstructorParameters<typeof RedisRefreshTokenStore>[0],
      {
        namespace: 'cluster',
      },
    );
    const tok = randomUUID();
    const fam = randomUUID();
    await s.store(tok, 'u', exp(), fam);
    const r = await Promise.all(Array.from({ length: 100 }, () => s.consume(tok, 'u')));
    expect(r.filter(Boolean)).toHaveLength(1);
    await s.revokeFamily(fam, 'u');
    const late = randomUUID();
    await s.store(late, 'u', exp(), fam);
    expect(await s.consume(late, 'u')).toBe(false);
  });

  it('a revoked family stays revoked for tokens in many different namespaces (different slots)', async () => {
    for (let i = 0; i < 20; i++) {
      const s = new RedisRefreshTokenStore(
        cluster as unknown as ConstructorParameters<typeof RedisRefreshTokenStore>[0],
        {
          namespace: `ns-${i}`,
        },
      );
      const fam = randomUUID();
      const t = randomUUID();
      await s.store(t, 'u', exp(), fam);
      await s.revokeFamily(fam, 'u');
      expect(await s.consume(t, 'u')).toBe(false);
    }
  });
});
