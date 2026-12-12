import { InMemoryStateBackend, ServerStateStore } from './server-state-store';
import { STATE_CONTEXT } from './cookie-state-store';

describe('InMemoryStateBackend', () => {
  it('consumes a record exactly once', async () => {
    const b = new InMemoryStateBackend();
    await b.put('k', 'v', 60, 'bucket', 10);
    expect(await b.take('k')).toBe('v');
    expect(await b.take('k')).toBeNull();
  });

  it('never returns an expired record and sweeps expired ones', async () => {
    let now = 1_000;
    const b = new InMemoryStateBackend(100, () => now);
    await b.put('old', 'v', 10, 'b1', 10);
    now += 11_000;
    await b.put('new', 'v', 10, 'b2', 10); // sweeps `old`
    expect(b.size).toBe(1);
    expect(await b.take('old')).toBeNull();
    expect(await b.take('new')).toBe('v');
  });

  it('evicts the oldest records of a bucket beyond its cap', async () => {
    const b = new InMemoryStateBackend();
    for (const k of ['a', 'b', 'c']) await b.put(k, k, 60, 'x', 2);
    expect(await b.take('a')).toBeNull();
    expect(await b.take('b')).toBe('b');
    expect(await b.take('c')).toBe('c');
  });

  it('evicts the oldest record globally beyond maxEntries', async () => {
    const b = new InMemoryStateBackend(2);
    for (const [k, bucket] of [
      ['a', '1'],
      ['b', '2'],
      ['c', '3'],
    ])
      await b.put(k, k, 60, bucket, 10);
    expect(b.size).toBe(2);
    expect(await b.take('a')).toBeNull();
  });

  it('rejects an invalid size', () => {
    expect(() => new InMemoryStateBackend(0)).toThrow();
  });
});

describe('ServerStateStore', () => {
  const req = (cookie?: string) => {
    const headers: string[][] = [];
    return {
      headers: cookie ? { cookie } : {},
      res: {
        setHeader: (n: string, v: string | string[]) => headers.push([n, ...[v].flat()]),
        getHeader: () => undefined,
      },
      sent: headers,
    } as any;
  };
  const issue = (store: ServerStateStore, r: any, verifier = 'ver', app: unknown = { x: 1 }) =>
    new Promise<string>((res, rej) =>
      store.store(r, verifier, app, {}, (e, h) => (e ? rej(e) : res(h as string))),
    );
  const verify = (store: ServerStateStore, r: any, state: string) =>
    new Promise<[unknown, unknown, unknown]>((res) =>
      store.verify(r, state, {}, (_e, ok, info) => res([_e, ok, info])),
    );
  const bindingCookie = (r: any) => String(r.sent[0][1]).split(';')[0];

  it('does not share records between providers', async () => {
    const backend = new InMemoryStateBackend();
    const google = new ServerStateStore('google', { backend });
    const github = new ServerStateStore('github', { backend });
    const r = req();
    const state = await issue(google, r);
    const cookie = bindingCookie(r).replace('authx_sb_google', 'authx_sb_github');
    const [, ok] = await verify(github, req(cookie), state);
    expect(ok).toBe(false);
  });

  it('round-trips verifier, strategy context and application state', async () => {
    const backend = new InMemoryStateBackend();
    const store = new ServerStateStore('p', { backend });
    const r = req();
    (r as any)[STATE_CONTEXT] = { nonce: 'n-1' };
    const state = await issue(store, r, 'verifier-1', { returnTo: '/x' });
    const cb = req(bindingCookie(r));
    const [, ok, info] = await verify(store, cb, state);
    expect(ok).toBe('verifier-1');
    expect(info).toEqual({ returnTo: '/x' });
    expect((cb as any)[STATE_CONTEXT]).toEqual({ nonce: 'n-1' });
  });

  it('reuses the binding cookie value of the same browser', async () => {
    const store = new ServerStateStore('p', { backend: new InMemoryStateBackend() });
    const r1 = req();
    await issue(store, r1);
    const r2 = req(bindingCookie(r1));
    await issue(store, r2);
    expect(bindingCookie(r2)).toBe(bindingCookie(r1));
  });

  it('fails when the response is unavailable and validates its options', async () => {
    const store = new ServerStateStore('p', { backend: new InMemoryStateBackend() });
    await expect(issue(store, { headers: {} })).rejects.toThrow(/response object/);
    expect(() => new ServerStateStore('p', { backend: {} as never })).toThrow();
    expect(
      () => new ServerStateStore('p', { backend: new InMemoryStateBackend(), maxAgeSeconds: 901 }),
    ).toThrow();
    expect(
      () =>
        new ServerStateStore('p', {
          backend: new InMemoryStateBackend(),
          maxOutstandingPerBrowser: 0,
        }),
    ).toThrow();
  });

  it('sets the Secure flag in production or behind HTTPS', async () => {
    const store = new ServerStateStore('p', { backend: new InMemoryStateBackend() });
    const r = req();
    r.headers['x-forwarded-proto'] = 'https';
    await issue(store, r);
    expect(r.sent[0][1]).toMatch(/; Secure/);
  });
});
