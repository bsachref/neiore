import { createServer, Server } from 'http';
import { AddressInfo } from 'net';
import { generateKeyPairSync, KeyObject } from 'crypto';
import * as jwt from 'jsonwebtoken';
import { Controller, Get } from '@nestjs/common';
import { AllowAuthenticated, AuthModule, AuthService, CurrentUser } from '../src';
import { bootApp, TestApp } from './helpers';

@Controller()
class MeController {
  @AllowAuthenticated() @Get('me') me(@CurrentUser('id') id: string) {
    return { id };
  }
}

const pair = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = (k: KeyObject, type: 'spki' | 'pkcs8') => k.export({ type, format: 'pem' }).toString();

describe('RS256 with static keys', () => {
  const { publicKey, privateKey } = pair();
  let t: TestApp;
  let auth: AuthService;

  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: {
            globalGuard: true,
            jwt: {
              algorithm: 'RS256',
              publicKey: pem(publicKey, 'spki'),
              privateKey: pem(privateKey, 'pkcs8'),
            },
          },
          authorization: { enabled: true, globalGuard: true },
        }),
      ],
      controllers: [MeController],
    });
    auth = t.app.get(AuthService);
  });
  afterAll(() => t.close());

  it('signs with the private key and verifies with the public key', async () => {
    const { accessToken } = await auth.generateTokens({ sub: 'rsa-user' });
    expect(jwt.decode(accessToken, { complete: true })?.header.alg).toBe('RS256');
    const res = await t.request('/me', { token: accessToken });
    expect(res.status).toBe(200);
    expect((res.body as any).id).toBe('rsa-user');
  });

  it('rejects the classic algorithm-confusion attack (HS256 signed with the public key)', async () => {
    const forged = jwt.sign({ sub: 'attacker' }, pem(publicKey, 'spki'), {
      algorithm: 'HS256',
      expiresIn: '5m',
    });
    expect((await t.request('/me', { token: forged })).status).toBe(401);
  });

  it('rejects tokens signed by another key', async () => {
    const other = pair().privateKey;
    const forged = jwt.sign({ sub: 'attacker' }, pem(other, 'pkcs8'), {
      algorithm: 'RS256',
      expiresIn: '5m',
    });
    expect((await t.request('/me', { token: forged })).status).toBe(401);
  });
});

describe('RS256 with JWKS', () => {
  const { publicKey, privateKey } = pair();
  let server: Server;
  let t: TestApp;
  const kid = 'key-1';
  const sign = (claims: object, options: jwt.SignOptions = {}) =>
    jwt.sign(claims, privateKey, {
      algorithm: 'RS256',
      keyid: kid,
      issuer: 'https://idp.test',
      audience: 'api://neiore',
      expiresIn: '5m',
      ...options,
    });

  beforeAll(async () => {
    server = createServer((req, res) => {
      if (req.url === '/jwks') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            keys: [{ ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }],
          }),
        );
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;

    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: {
            globalGuard: true,
            jwt: {
              algorithm: 'RS256',
              jwksUri: `http://127.0.0.1:${port}/jwks`,
              issuer: 'https://idp.test',
              audience: 'api://neiore',
            },
          },
          authorization: { enabled: true, globalGuard: true },
        }),
      ],
      controllers: [MeController],
    });
  });
  afterAll(async () => {
    await t?.close();
    await new Promise((resolve) => server.close(resolve));
  });

  it('verifies tokens with keys fetched from the JWKS endpoint', async () => {
    const token = sign({ sub: 'jwks-user' });
    const res = await t.request('/me', { token });
    expect(res.status).toBe(200);
    expect((res.body as any).id).toBe('jwks-user');
  });

  it('rejects tokens with an unknown key id', async () => {
    const token = sign({ sub: 'x' }, { keyid: 'unknown' });
    expect((await t.request('/me', { token })).status).toBe(401);
  });

  it('rejects a validly signed token minted for another audience or issuer (token confusion)', async () => {
    const wrongAudience = sign({ sub: 'x' }, { audience: 'api://other-service' });
    const wrongIssuer = sign({ sub: 'x' }, { issuer: 'https://other-idp.test' });
    expect((await t.request('/me', { token: wrongAudience })).status).toBe(401);
    expect((await t.request('/me', { token: wrongIssuer })).status).toBe(401);
  });
});
