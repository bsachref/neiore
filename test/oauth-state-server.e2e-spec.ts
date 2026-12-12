import { Controller, Get, Injectable, UseGuards } from '@nestjs/common';
import {
  AuthGuard,
  AuthModule,
  CurrentUser,
  InMemoryStateBackend,
  Public,
  UseStrategy,
  UserResolver,
} from '../src';
import { oauth2Factory } from './support/oauth2-test-strategy';
import { FakeProvider } from './support/fake-provider';
import { bootApp, SECRET, TestApp } from './helpers';

@Injectable()
class Resolver implements UserResolver {
  resolve(identity: any) {
    return { ...identity, roles: ['member'] };
  }
}

@Controller('auth')
class FlowController {
  @Public() @UseStrategy('fake') @UseGuards(AuthGuard) @Get('fake/login') login() {
    return 'unreachable';
  }
  @Public() @UseStrategy('fake') @UseGuards(AuthGuard) @Get('fake/callback') callback(
    @CurrentUser() u: any,
  ) {
    return u;
  }
}

const cookieFrom = (headers: Headers) =>
  (headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).join('; ');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('F-07: server-side OAuth state store', () => {
  const provider = new FakeProvider();
  const backend = new InMemoryStateBackend(1000);
  let t: TestApp;

  async function start(): Promise<{ state: string; cookie: string; res: any }> {
    const res = await t.request('/auth/fake/login');
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('location')!);
    provider.challenge = location.searchParams.get('code_challenge')!;
    return { state: location.searchParams.get('state')!, cookie: cookieFrom(res.headers), res };
  }
  const callback = (state: string, cookie?: string) =>
    t.request(`/auth/fake/callback?code=c1&state=${state}`, {
      headers: cookie ? { cookie } : {},
    });

  beforeAll(async () => {
    await provider.start();
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: {
            jwt: { secret: SECRET },
            userResolver: Resolver,
            stateStore: {
              mode: 'server',
              backend,
              maxAgeSeconds: 1,
              maxOutstandingPerBrowser: 2,
            },
            strategies: [
              {
                name: 'fake',
                factory: oauth2Factory('fake', {
                  authorizationURL: `${provider.base}/authorize`,
                  tokenURL: `${provider.base}/token`,
                  userProfileURL: `${provider.base}/me`,
                  clientID: provider.clientId,
                  clientSecret: 'shh-secret',
                  callbackURL: 'http://127.0.0.1/auth/fake/callback',
                }),
              },
            ],
          },
        }),
      ],
      controllers: [FlowController],
      providers: [Resolver],
    });
  });
  afterAll(async () => {
    await t.close();
    await provider.stop();
  });

  it('issues an opaque 256-bit state and a browser-binding cookie, nothing else in the browser', async () => {
    const { state, res } = await start();
    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const cookies = res.headers.getSetCookie();
    expect(cookies).toHaveLength(1);
    expect(cookies[0]).toMatch(/^authx_sb_fake=[A-Za-z0-9_-]{43};/);
    expect(cookies[0]).toMatch(/HttpOnly/);
    expect(cookies[0]).toMatch(/SameSite=Lax/);
    expect(cookies[0]).not.toContain(provider.challenge); // no PKCE material in the browser
  });

  it('completes the login for the browser that started it', async () => {
    const { state, cookie } = await start();
    const res = await callback(state, cookie);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ id: '42', provider: 'fake', roles: ['member'] });
    expect(provider.tokenRequests.at(-1)!.get('code_verifier')).toBeTruthy();
  });

  it('rejects a replay of a completed callback even when the cookie is still present', async () => {
    const { state, cookie } = await start();
    expect((await callback(state, cookie)).status).toBe(200);
    expect((await callback(state, cookie)).status).toBe(401);
  });

  it('lets exactly one of several concurrent callbacks succeed', async () => {
    const { state, cookie } = await start();
    const results = await Promise.all(Array.from({ length: 8 }, () => callback(state, cookie)));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 401)).toHaveLength(7);
  });

  it('rejects a callback from another browser (login CSRF / stolen state)', async () => {
    const victim = await start();
    const attacker = await start(); // a different browser: new binding cookie
    expect(attacker.cookie).not.toEqual(victim.cookie);
    expect((await callback(victim.state, attacker.cookie)).status).toBe(401);
    // the stolen state is burned; the victim has to restart, but the attacker never logs in
    expect((await callback(victim.state, victim.cookie)).status).toBe(401);
  });

  it('rejects a callback without the binding cookie, a forged state and a malformed state', async () => {
    const { state, cookie } = await start();
    expect((await callback(state)).status).toBe(401);
    const second = await start();
    expect((await callback('x'.repeat(43), second.cookie)).status).toBe(401);
    expect((await callback('short', second.cookie)).status).toBe(401);
    expect(cookie).toBeTruthy();
  });

  it('expires a state after its lifetime', async () => {
    const { state, cookie } = await start();
    await sleep(1200);
    expect((await callback(state, cookie)).status).toBe(401);
  });

  it('limits outstanding states per browser, discarding the oldest', async () => {
    const first = await start();
    const second = await start().then(async (s) => ({ ...s, cookie: first.cookie }));
    // re-issue from the same browser by sending its binding cookie
    const challenges = new Map<string, string>();
    const issue = async () => {
      const res = await t.request('/auth/fake/login', { headers: { cookie: first.cookie } });
      const location = new URL(res.headers.get('location')!);
      const state = location.searchParams.get('state')!;
      challenges.set(state, location.searchParams.get('code_challenge')!);
      return state;
    };
    const finish = (state: string) => {
      provider.challenge = challenges.get(state) ?? '';
      return callback(state, first.cookie);
    };
    const a = await issue();
    const b = await issue();
    const c = await issue();
    expect((await finish(a)).status).toBe(401); // evicted (cap is 2)
    expect((await finish(b)).status).toBe(200);
    expect((await finish(c)).status).toBe(200);
    expect(second.state).toBeTruthy();
  });

  it('keeps total memory bounded', async () => {
    const small = new InMemoryStateBackend(5);
    for (let i = 0; i < 50; i++) await small.put(`k${i}`, 'v', 60, `b${i}`, 10);
    expect(small.size).toBe(5);
    expect(await small.take('k0')).toBeNull();
    expect(await small.take('k49')).toBe('v');
  });
});
