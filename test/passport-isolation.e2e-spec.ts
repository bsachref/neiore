import { Controller, Get, UseGuards } from '@nestjs/common';
import passport from 'passport';
import { AUTHX_PASSPORT } from '../src/common/constants';
import { AuthGuard, AuthModule, CurrentUser, Public, UseStrategy } from '../src';
import { bootApp, signHs, TestApp } from './helpers';

@Controller()
class Routes {
  @UseGuards(AuthGuard) @Get('me') me(@CurrentUser() u: any) {
    return { sub: u.id ?? u.sub };
  }
  @Public() @UseStrategy('google') @UseGuards(AuthGuard) @Get('login') login() {
    return 'unreachable';
  }
}

const secretA = 'A-secret-'.repeat(6);
const secretB = 'B-secret-'.repeat(6);

const config = (secret: string, clientId: string) => ({
  authentication: {
    jwt: { secret },
    social: {
      google: {
        enabled: true,
        clientId,
        clientSecret: 'google-secret-' + clientId,
        callbackURL: 'http://127.0.0.1/auth/google/callback',
      },
    },
  },
});

describe('F-12: Passport isolation between AuthX modules in one process', () => {
  let a: TestApp;
  let b: TestApp;

  beforeAll(async () => {
    a = await bootApp({
      imports: [AuthModule.forRoot(config(secretA, 'client-A'))],
      controllers: [Routes],
    });
    b = await bootApp({
      imports: [AuthModule.forRoot(config(secretB, 'client-B'))],
      controllers: [Routes],
    });
  });
  afterAll(async () => {
    await a?.close().catch(() => undefined);
    await b?.close().catch(() => undefined);
  });

  it('registers nothing on the global Passport singleton', () => {
    for (const name of ['jwt', 'google', 'facebook', 'x']) {
      expect((passport as any)._strategy(name)).toBeUndefined();
    }
  });

  it('validates each application against its own JWT strategy, even with the same strategy name', async () => {
    const tokenA = signHs({ sub: 'alice' }, {}, secretA);
    const tokenB = signHs({ sub: 'bob' }, {}, secretB);
    expect((await a.request('/me', { token: tokenA })).body).toEqual({ sub: 'alice' });
    expect((await b.request('/me', { token: tokenB })).body).toEqual({ sub: 'bob' });
    expect((await a.request('/me', { token: tokenB })).status).toBe(401);
    expect((await b.request('/me', { token: tokenA })).status).toBe(401);
  });

  it('keeps provider configuration separate (same name, different client ids)', async () => {
    const la = new URL((await a.request('/login')).headers.get('location')!);
    const lb = new URL((await b.request('/login')).headers.get('location')!);
    expect(la.searchParams.get('client_id')).toBe('client-A');
    expect(lb.searchParams.get('client_id')).toBe('client-B');
  });

  it('removes only its own strategies when an application stops', async () => {
    const instanceA = a.app.get(AUTHX_PASSPORT);
    expect((instanceA as any)._strategy('jwt')).toBeDefined();
    await a.close();
    expect((instanceA as any)._strategy('jwt')).toBeUndefined();
    expect((instanceA as any)._strategy('google')).toBeUndefined();
    const tokenB = signHs({ sub: 'bob' }, {}, secretB);
    expect((await b.request('/me', { token: tokenB })).body).toEqual({ sub: 'bob' });
  });
});
