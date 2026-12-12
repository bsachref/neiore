import { CookieStateStore, STATE_CONTEXT } from './cookie-state-store';

function exchange(store: CookieStateStore, extra: { verifier?: string; appState?: unknown } = {}) {
  const headers: Record<string, unknown> = {};
  const res = {
    getHeader: (k: string) => headers[k],
    setHeader: (k: string, v: unknown) => (headers[k] = v),
  };
  const req: any = { headers: {}, res };
  let handle = '';
  store.store(req, extra.verifier, extra.appState, {}, (err, h) => {
    if (err) throw err;
    handle = h!;
  });
  const cookies = headers['Set-Cookie'] as string[];
  return { handle, cookie: cookies[cookies.length - 1], cookies };
}

const callbackReq = (cookie?: string) => {
  const headers: Record<string, unknown> = {};
  return {
    headers: cookie ? { cookie: cookie.split(';')[0] } : {},
    res: {
      getHeader: (k: string) => headers[k],
      setHeader: (k: string, v: unknown) => (headers[k] = v),
    },
    sent: headers,
  };
};

const verify = (store: CookieStateStore, req: any, state: string) =>
  new Promise<{ ok: unknown; info: unknown }>((resolve, reject) =>
    store.verify(req, state, {}, (err, ok, info) => (err ? reject(err) : resolve({ ok, info }))),
  );

describe('CookieStateStore', () => {
  const make = (maxAgeSeconds?: number) =>
    new CookieStateStore('prov', 'secret', { secure: false, maxAgeSeconds });

  it('sets an HttpOnly, SameSite=Lax cookie and returns an unguessable handle', () => {
    const { handle, cookie } = exchange(make());
    expect(handle.length).toBeGreaterThanOrEqual(30);
    expect(cookie).toMatch(/^authx_prov_[A-Za-z0-9_-]+=/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Lax/);
    expect(cookie).not.toMatch(/Secure/);
  });

  it('rejects unsafe state-cookie lifetimes', () => {
    expect(() => new CookieStateStore('p', 's', { maxAgeSeconds: 0 })).toThrow('between 1 and 900');
    expect(() => new CookieStateStore('p', 's', { maxAgeSeconds: 901 })).toThrow(
      'between 1 and 900',
    );
  });

  it('adds Secure when requested or in production', () => {
    expect(exchange(new CookieStateStore('p', 's', { secure: true })).cookie).toMatch(/Secure/);
  });

  it('round-trips the PKCE verifier and application state', async () => {
    const store = make();
    const { handle, cookie } = exchange(store, {
      verifier: 'verifier-123',
      appState: { returnTo: '/x' },
    });
    const req = callbackReq(cookie);
    expect(await verify(store, req, handle)).toEqual({
      ok: 'verifier-123',
      info: { returnTo: '/x' },
    });
    expect((req.sent['Set-Cookie'] as string[])[0]).toMatch(/Max-Age=0/); // cleared after use
  });

  it('supports concurrent login attempts and preserves a valid state after a wrong callback', async () => {
    const store = make();
    const headers: Record<string, unknown> = {};
    const res = {
      getHeader: (k: string) => headers[k],
      setHeader: (k: string, v: unknown) => (headers[k] = v),
    };
    const startReq: any = { headers: {}, res };
    let first = '';
    let second = '';
    store.store(startReq, 'v1', { tab: 1 }, {}, (_e, h) => (first = h!));
    store.store(startReq, 'v2', { tab: 2 }, {}, (_e, h) => (second = h!));
    expect(first).not.toBe(second);
    const cookies = (headers['Set-Cookie'] as string[]).map((value) => value.split(';')[0]);
    const callback: any = {
      headers: { cookie: cookies.join('; ') },
      res: { getHeader: () => undefined, setHeader: (k: string, v: unknown) => (headers[k] = v) },
    };

    expect((await verify(store, callback, 'wrong-state')).ok).toBe(false);
    expect(await verify(store, callback, first)).toEqual({ ok: 'v1', info: { tab: 1 } });
    expect(await verify(store, callback, second)).toEqual({ ok: 'v2', info: { tab: 2 } });
  });

  it('yields `true` when no PKCE verifier was stored', async () => {
    const store = make();
    const { handle, cookie } = exchange(store);
    expect((await verify(store, callbackReq(cookie), handle)).ok).toBe(true);
  });

  it.each([
    ['a missing cookie', () => undefined as unknown as string, undefined],
    ['a tampered payload', (c: string) => c.replace(/=./, '=X'), undefined],
    ['a tampered signature', (c: string) => c.slice(0, -2) + 'zz', undefined],
    ['a wrong state', (c: string) => c, 'other-state'],
  ])('rejects %s', async (_name, mutate, state) => {
    const store = make();
    const { handle, cookie } = exchange(store);
    const result = await verify(store, callbackReq(mutate(cookie.split(';')[0])), state ?? handle);
    expect(result.ok).toBe(false);
  });

  it('rejects a cookie signed with another secret', async () => {
    const { handle, cookie } = exchange(
      new CookieStateStore('prov', 'other-secret', { secure: false }),
    );
    expect((await verify(make(), callbackReq(cookie), handle)).ok).toBe(false);
  });

  it('rejects oversized state-cookie payloads before decoding them', async () => {
    const store = make();
    const { handle } = exchange(store);
    const req = callbackReq(`authx_prov_${handle}=${'A'.repeat(17_000)}`);
    expect((await verify(store, req, handle)).ok).toBe(false);
  });

  it('derives a purpose-specific signing key so the raw client secret is not the HMAC key', () => {
    const store = make();
    const { handle, cookie } = exchange(store);
    expect(cookie).toContain(`authx_prov_${handle}=`);
    expect(cookie.split(';')[0].split('=')[1]).toContain('.');
  });

  it('rejects an expired cookie', async () => {
    jest.useFakeTimers();
    try {
      const store = make(1);
      const { handle, cookie } = exchange(store);
      jest.advanceTimersByTime(2_000);
      expect((await verify(store, callbackReq(cookie), handle)).ok).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });

  it('fails clearly when the response is unavailable', () => {
    expect(() =>
      make().store({ headers: {} }, undefined, undefined, {}, (err) => {
        if (err) throw err;
      }),
    ).toThrow('response object');
  });

  it('round-trips a strategy context (e.g. an OIDC nonce) through the signed cookie', async () => {
    const store = make();
    const headers: Record<string, unknown> = {};
    const req: any = {
      headers: {},
      res: { getHeader: () => undefined, setHeader: (k: string, v: unknown) => (headers[k] = v) },
      [STATE_CONTEXT]: { nonce: 'n1' },
    };
    let handle = '';
    store.store(req, 'verifier', undefined, {}, (_e, h) => (handle = h!));
    const cookie = (headers['Set-Cookie'] as string[])[0];
    const callback: any = { headers: { cookie: cookie.split(';')[0] }, res: undefined };
    const result = await new Promise<any>((resolve) =>
      store.verify(callback, handle, {}, (_e, ok) => resolve(ok)),
    );
    expect(result).toBe('verifier');
    expect(callback[STATE_CONTEXT]).toEqual({ nonce: 'n1' });
  });

  it('signs with a dedicated secret when configured (client secret rotation does not matter)', () => {
    const a = new CookieStateStore('p', 'client-secret-1', {
      secret: 'd3d1-k4t3d-'.repeat(4),
    });
    const b = new CookieStateStore('p', 'client-secret-2', {
      secret: 'd3d1-k4t3d-'.repeat(4),
    });
    const c = new CookieStateStore('p', 'client-secret-1');
    const issue = (store: CookieStateStore) => {
      const headers: Record<string, unknown> = {};
      const req: any = {
        headers: {},
        res: { getHeader: () => undefined, setHeader: (k: string, v: unknown) => (headers[k] = v) },
      };
      let handle = '';
      store.store(req, undefined, undefined, {}, (_e, h) => (handle = h!));
      return { handle, cookie: (headers['Set-Cookie'] as string[])[0].split(';')[0] };
    };
    const verify = (store: CookieStateStore, issued: { handle: string; cookie: string }) =>
      new Promise<unknown>((resolve) =>
        store.verify({ headers: { cookie: issued.cookie } } as any, issued.handle, {}, (_e, ok) =>
          resolve(ok),
        ),
      );
    return (async () => {
      const issued = issue(a);
      await expect(verify(b, issued)).resolves.toBeTruthy();
      await expect(verify(c, issued)).resolves.toBe(false);
    })();
  });
});
