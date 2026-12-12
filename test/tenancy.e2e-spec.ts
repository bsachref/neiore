import { Controller, Get, Injectable } from '@nestjs/common';
import { AuthModule, AuthRequest, AllowAuthenticated, TenantResolver } from '../src';
import { bootApp, SECRET, signHs, TestApp } from './helpers';

@Injectable()
class HeaderTenantResolver implements TenantResolver {
  resolve(request: AuthRequest) {
    return request.headers?.['x-tenant'] as string | undefined;
  }
}

@Controller()
class TenantController {
  @AllowAuthenticated() @Get('data') data() {
    return 'data';
  }
}

describe('tenancy', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: { globalGuard: true, jwt: { secret: SECRET } },
          authorization: {
            enabled: true,
            globalGuard: true,
            tenancy: { enabled: true, resolver: HeaderTenantResolver },
          },
        }),
      ],
      controllers: [TenantController],
      providers: [HeaderTenantResolver],
    });
  });
  afterAll(() => t.close());

  const call = (claims: Record<string, unknown>, tenant?: string) =>
    t.request('/data', { token: signHs(claims), headers: tenant ? { 'x-tenant': tenant } : {} });

  it('allows a user inside their own tenant', async () => {
    expect((await call({ tenantId: 'acme' }, 'acme')).status).toBe(200);
  });
  it('denies cross-tenant access', async () => {
    expect((await call({ tenantId: 'acme' }, 'globex')).status).toBe(403);
  });
  it('denies when the tenant cannot be resolved', async () => {
    expect((await call({ tenantId: 'acme' })).status).toBe(403);
  });
  it('denies users that do not belong to any tenant', async () => {
    expect((await call({}, 'acme')).status).toBe(403);
  });
});
