import Redis from 'ioredis';
import { RedisStateBackend } from './server-state-store';

/**
 * Integration test against a real Redis (>= 6.2). Set AUTHX_TEST_REDIS_URL to run it, for example
 * `AUTHX_TEST_REDIS_URL=redis://127.0.0.1:6379`. Without it the suite is reported as skipped.
 */
const url = process.env.AUTHX_TEST_REDIS_URL;
const maybe = url ? describe : describe.skip;

maybe('RedisStateBackend (real Redis)', () => {
  let client: Redis;
  let backend: RedisStateBackend;
  const prefix = `authx-test-${process.pid}:`;

  beforeAll(() => {
    client = new Redis(url as string);
    backend = new RedisStateBackend(client as never, prefix);
  });
  afterAll(async () => {
    const keys = await client.keys(`${prefix}*`);
    if (keys.length) await client.del(...keys);
    await client.quit();
  });

  it('consumes a record exactly once across concurrent takers', async () => {
    await backend.put('k1', 'v', 30, 'b', 10);
    const results = await Promise.all(Array.from({ length: 20 }, () => backend.take('k1')));
    expect(results.filter((r) => r === 'v')).toHaveLength(1);
  });

  it('expires records', async () => {
    await backend.put('k2', 'v', 1, 'b2', 10);
    await new Promise((r) => setTimeout(r, 1300));
    expect(await backend.take('k2')).toBeNull();
  });

  it('caps outstanding records per bucket, dropping the oldest', async () => {
    for (const k of ['a', 'b', 'c', 'd']) {
      await backend.put(k, k, 30, 'cap', 2);
      await new Promise((r) => setTimeout(r, 5)); // distinct scores
    }
    expect(await backend.take('a')).toBeNull();
    expect(await backend.take('b')).toBeNull();
    expect(await backend.take('c')).toBe('c');
    expect(await backend.take('d')).toBe('d');
  });
});
