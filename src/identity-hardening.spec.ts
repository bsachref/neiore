import { inspect } from 'util';
import {
  buildOAuthIdentity,
  fetchJsonProfile,
  getProviderCredentials,
} from './authentication/strategies/common/identity';

describe('identity: provider credentials are not part of the default user object', () => {
  const identity = () =>
    buildOAuthIdentity(
      'google',
      { id: '1', email: 'a@x.io', email_verified: true },
      { accessToken: 'SECRET-AT', refreshToken: 'SECRET-RT', id_token: 'SECRET-ID' },
    );

  it('does not serialize tokens (JSON, spread, keys)', () => {
    const user = identity();
    expect(JSON.stringify(user)).not.toMatch(/SECRET-/);
    expect(JSON.stringify({ ...user })).not.toMatch(/SECRET-/);
    expect(Object.keys(user)).not.toContain('oauth');
  });

  it('does not leak through util.inspect (logging)', () => {
    expect(inspect(identity(), { depth: 5 })).not.toMatch(/SECRET-/);
  });

  it('exposes credentials only through the explicit accessor', () => {
    const user = identity();
    expect(getProviderCredentials(user)).toEqual({
      accessToken: 'SECRET-AT',
      refreshToken: 'SECRET-RT',
      id_token: 'SECRET-ID',
    });
    expect(getProviderCredentials({ id: 'x' })).toBeUndefined();
  });

  it('keeps `user.oauth` readable for UserResolver implementations that opt in', () => {
    expect(identity().oauth).toMatchObject({ accessToken: 'SECRET-AT' });
  });

  it('only marks emails verified when the provider says so', () => {
    expect(buildOAuthIdentity('facebook', { id: '2', email: 'b@x.io' }, {}).emailVerified).toBe(
      false,
    );
    expect(
      buildOAuthIdentity('google', { id: '2', email: 'b@x.io', email_verified: 'false' }, {})
        .emailVerified,
    ).toBe(false);
  });
});

describe('fetchJsonProfile: bounded streaming read', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  it('aborts a chunked oversized response without a content-length, before reading it all', async () => {
    let pulled = 0;
    let cancelled = false;
    const chunk = new Uint8Array(100_000).fill(0x20); // 100 kB of spaces per chunk
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1;
        if (pulled > 1000) return controller.close();
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    global.fetch = jest.fn(async () => new Response(body, { status: 200 })) as never;
    await expect(fetchJsonProfile('https://p.example/me', 'tok')).rejects.toThrow(/too large/);
    expect(cancelled).toBe(true);
    expect(pulled).toBeLessThan(50); // ~1 MB limit, nowhere near 100 MB
  });

  it('rejects invalid JSON and non-ok responses with generic messages', async () => {
    global.fetch = jest.fn(async () => new Response('not json', { status: 200 })) as never;
    await expect(fetchJsonProfile('https://p.example/me', 'tok')).rejects.toThrow(/valid JSON/);
    global.fetch = jest.fn(async () => new Response('x', { status: 500 })) as never;
    await expect(fetchJsonProfile('https://p.example/me', 'tok')).rejects.toThrow(/\(500\)/);
  });

  it('parses a normal profile', async () => {
    global.fetch = jest.fn(async () => new Response('{"id":"7"}', { status: 200 })) as never;
    await expect(fetchJsonProfile('https://p.example/me', 'tok')).resolves.toEqual({ id: '7' });
  });
});
