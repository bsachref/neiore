import { Controller, Get } from '@nestjs/common';
import { AuthModule, Permissions, Roles } from '../src';
import { bootApp, SECRET, signHs, TestApp } from './helpers';

@Controller()
class AdminController {
  @Roles('admin') @Get('admin') admin() {
    return 'ok';
  }
  @Permissions('articles:write') @Get('write') write() {
    return 'ok';
  }
}

describe('string-valued role/permission claims (regression F-02)', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: { globalGuard: true, jwt: { secret: SECRET } },
          authorization: { enabled: true, globalGuard: true },
        }),
      ],
      controllers: [AdminController],
    });
  });
  afterAll(() => t?.close());

  it('does not grant a role by substring', async () => {
    const token = signHs({ roles: 'administrator' });
    expect((await t.request('/admin', { token })).status).toBe(403);
  });
  it('does not grant a permission by substring', async () => {
    const token = signHs({ permissions: 'articles:write-all' });
    expect((await t.request('/write', { token })).status).toBe(403);
  });
  it('still accepts an exact single-string claim and arrays', async () => {
    expect((await t.request('/admin', { token: signHs({ roles: 'admin' }) })).status).toBe(200);
    expect((await t.request('/admin', { token: signHs({ roles: ['admin'] }) })).status).toBe(200);
  });
});
