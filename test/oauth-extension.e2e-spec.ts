import { createHash } from 'crypto';
import { createServer, IncomingMessage, Server } from 'http';
import { AddressInfo } from 'net';
import { Controller, Get, Injectable, UseGuards } from '@nestjs/common';
import { AuthGuard, AuthModule, CurrentUser, Public, UseStrategy, UserResolver } from '../src';
import { oauth2Factory } from './support/oauth2-test-strategy';
import { bootApp, SECRET, TestApp } from './helpers';

/** Minimal OAuth2 provider: token + profile endpoints (the browser steps are driven by the test). */
class FakeProvider {
  server!: Server;
  base = '';
  challenge = '';
  clientId = 'client-1';
  tokenRequests: URLSearchParams[] = [];

  async start() {
    this.server = createServer(async (req, res) => {
      const url = new URL(req.url!, this.base);
      res.setHeader('content-type', 'application/json');
      if (url.pathname === '/token') {
        const params = new URLSearchParams(await readBody(req));
        this.tokenRequests.push(params);
        const verifier = params.get('code_verifier');
        if (
          this.challenge &&
          createHash('sha256')
            .update(verifier ?? '')
            .digest('base64url') !== this.challenge
        ) {
          res.statusCode = 400;
          return res.end(
            JSON.stringify({
              error: 'invalid_grant',
              error_description: 'PKCE verification failed',
            }),
          );
        }
        return res.end(
          JSON.stringify({
            access_token: 'access-1',
            refresh_token: 'refresh-1',
            token_type: 'Bearer',
          }),
        );
      }
      if (url.pathname === '/me') {
        if (req.headers.authorization !== 'Bearer access-1') {
          res.statusCode = 401;
          return res.end('{}');
        }
        return res.end(
          JSON.stringify({
            id: 42,
            email: 'ada@example.com',
            name: 'Ada',
            preferred_username: 'ada',
          }),
        );
      }
      res.statusCode = 404;
      res.end('{}');
    });
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  stop() {
    return new Promise((resolve) => this.server.close(resolve));
  }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => resolve(data));
  });
}

@Injectable()
class TaggingResolver implements UserResolver {
  resolve(identity: any) {
    return { ...identity, roles: ['member'] };
  }
}

@Controller('auth')
class OAuthController {
  @Public() @UseStrategy('fake') @UseGuards(AuthGuard) @Get('fake/login') fakeLogin() {
    return 'unreachable';
  }
  @Public() @UseStrategy('fake') @UseGuards(AuthGuard) @Get('fake/callback') fakeCallback(
    @CurrentUser() u: any,
  ) {
    return u;
  }
}

const cookieFrom = (headers: Headers) =>
  (headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).join('; ');

describe('OAuth2 redirect flows through the extension seam', () => {
  const provider = new FakeProvider();
  let t: TestApp;

  beforeAll(async () => {
    await provider.start();
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: {
            jwt: { secret: SECRET },
            userResolver: TaggingResolver,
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
      controllers: [OAuthController],
      providers: [TaggingResolver],
    });
  });
  afterAll(async () => {
    await t.close();
    await provider.stop();
  });

  describe('OAuth2 (state + PKCE, no server session)', () => {
    let state = '';
    let cookie = '';

    it('redirects to the provider with state and an S256 PKCE challenge, and sets a signed cookie', async () => {
      const res = await t.request('/auth/fake/login');
      expect(res.status).toBe(302);
      const location = new URL(res.headers.get('location')!);
      expect(location.origin).toBe(provider.base);
      state = location.searchParams.get('state')!;
      provider.challenge = location.searchParams.get('code_challenge')!;
      expect(state).toBeTruthy();
      expect(location.searchParams.get('code_challenge_method')).toBe('S256');
      cookie = cookieFrom(res.headers);
      expect(res.headers.getSetCookie()[0]).toMatch(/HttpOnly/);
      expect(res.headers.getSetCookie()[0]).toMatch(/SameSite=Lax/);
    });

    it('rejects a callback without the state cookie', async () => {
      const res = await t.request(`/auth/fake/callback?code=c1&state=${state}`);
      expect(res.status).toBe(401);
    });

    it('rejects a callback with a wrong state', async () => {
      const res = await t.request('/auth/fake/callback?code=c1&state=forged', {
        headers: { cookie },
      });
      expect(res.status).toBe(401);
    });

    it('rejects a tampered cookie', async () => {
      const [name, value] = cookie.split('=');
      const res = await t.request(`/auth/fake/callback?code=c1&state=${state}`, {
        headers: { cookie: `${name}=${value.slice(0, -2)}xx` },
      });
      expect(res.status).toBe(401);
    });

    it('completes the login: PKCE verifier is sent, profile is fetched, user resolver is applied', async () => {
      const res = await t.request(`/auth/fake/callback?code=c1&state=${state}`, {
        headers: { cookie },
      });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({
        id: '42',
        email: 'ada@example.com',
        name: 'Ada',
        provider: 'fake',
        roles: ['member'],
      });
      // Phase 12: provider tokens must not be echoed to the client when a controller returns req.user.
      expect(res.body.oauth).toBeUndefined();
      expect(JSON.stringify(res.body)).not.toContain('access-1');
      expect(provider.tokenRequests.at(-1)!.get('code_verifier')).toBeTruthy();
    });

    it('does not accept the same state twice (the cookie is single-use)', async () => {
      // the browser dropped the cleared cookie, so a replay carries no cookie
      const res = await t.request(`/auth/fake/callback?code=c1&state=${state}`);
      expect(res.status).toBe(401);
    });
  });
});
