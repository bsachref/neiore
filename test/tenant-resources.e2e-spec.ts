import { Controller, ExecutionContext, Get, Injectable, Param } from '@nestjs/common';
import {
  AuthModule,
  AuthRequest,
  Authorize,
  ResourceLoader,
  ResourceLoadContext,
  ResourceResolver,
  TenantResolver,
} from '../src';
import { Resource } from '../src/authorization/decorators/resource';
import { bootApp, signHs, TestApp } from './helpers';

const articles: Record<string, Record<string, unknown>> = {
  a1: { id: 'a1', tenantId: 'acme', ownerId: 'u1' },
  g1: { id: 'g1', tenantId: 'globex', ownerId: 'u1' }, // same owner id, different tenant
  n1: { id: 'n1', ownerId: 'u1' }, // no tenant owner recorded
  shared: { id: 'shared', ownerId: 'u1' },
};

const seen: Array<ResourceLoadContext | undefined> = [];

/** Deliberately naive: ignores the tenant, so the framework's own check is what is tested. */
@Injectable()
class NaiveLoader implements ResourceLoader {
  load(id: unknown, _ctx: ExecutionContext, trusted?: ResourceLoadContext) {
    seen.push(trusted);
    return articles[String(id)];
  }
}

@Injectable()
class ArticleResolver implements ResourceResolver {
  resolve(context: ExecutionContext, trusted?: ResourceLoadContext) {
    seen.push(trusted);
    return articles[context.switchToHttp().getRequest().params.id];
  }
}

@Injectable()
class HeaderTenant implements TenantResolver {
  resolve(request: AuthRequest) {
    return request.headers?.['x-tenant'] as string | undefined;
  }
}

const own = { condition: { ownerId: '$user.id' } };

@Controller('articles')
class ArticleController {
  @Authorize(own)
  @Resource({ source: 'params', property: 'id', loader: NaiveLoader })
  @Get('loaded/:id')
  loaded(@Param('id') id: string) {
    return { id };
  }

  @Authorize(own)
  @Resource({ resolver: ArticleResolver })
  @Get('resolved/:id')
  resolved(@Param('id') id: string) {
    return { id };
  }

  @Authorize(own)
  @Resource({ source: 'params', property: 'id', loader: NaiveLoader, tenantScoped: false })
  @Get('shared/:id')
  shared(@Param('id') id: string) {
    return { id };
  }

  /** No loader: the "resource" would be whatever the client sent. */
  @Authorize({ condition: { ownerId: '$user.id' } })
  @Resource({ source: 'query', property: 'ownerId' })
  @Get('untrusted')
  untrusted() {
    return 'reached';
  }

  @Authorize({ condition: { ownerId: '$user.id' } })
  @Resource({ source: 'query', property: 'ownerId', allowUntrustedInput: true })
  @Get('untrusted-allowed')
  untrustedAllowed() {
    return 'reached';
  }
}

const boot = (tenancy: Record<string, unknown>) =>
  bootApp({
    imports: [
      AuthModule.forRoot({
        authentication: { globalGuard: true, jwt: { secret: 's3cr3t-'.repeat(8) } },
        authorization: { enabled: true, globalGuard: true, tenancy: tenancy as never },
      }),
    ],
    controllers: [ArticleController],
    providers: [NaiveLoader, ArticleResolver, HeaderTenant],
  });

describe('F-09: tenant context and resource resolution', () => {
  describe('tenant derived from the authenticated user (no resolver)', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await boot({ enabled: true });
    });
    afterAll(() => t.close());
    beforeEach(() => (seen.length = 0));

    const call = (
      path: string,
      claims: Record<string, unknown> = { sub: 'u1', tenantId: 'acme' },
      headers = {},
    ) => t.request(path, { token: signHs(claims), headers });

    it('hands the loader the tenant of the authenticated user, ignoring tenant hints in the request', async () => {
      const res = await call('/articles/loaded/a1?tenantId=globex&tenant=globex', undefined, {
        'x-tenant': 'globex',
        'x-tenant-id': 'globex',
      });
      expect(res.status).toBe(200);
      expect(seen[0]?.tenant).toBe('acme');
      expect((seen[0]?.user as any).id).toBe('u1');
    });

    it("hides another tenant's entity as not found, even when the owner id matches", async () => {
      const foreign = await call('/articles/loaded/g1');
      const missing = await call('/articles/loaded/does-not-exist');
      expect(foreign.status).toBe(404);
      expect(missing.status).toBe(404);
      expect(foreign.body).toEqual(missing.body);
    });

    it('denies an entity that records no tenant owner', async () => {
      expect((await call('/articles/loaded/n1')).status).toBe(403);
    });

    it('allows deliberately shared resources through tenantScoped: false', async () => {
      expect((await call('/articles/shared/shared')).status).toBe(200);
    });

    it('applies the same checks to custom resolvers and passes them the trusted tenant', async () => {
      expect((await call('/articles/resolved/a1')).status).toBe(200);
      expect(seen[0]?.tenant).toBe('acme');
      expect((await call('/articles/resolved/g1')).status).toBe(404);
    });

    it('denies a user without a tenant', async () => {
      expect((await call('/articles/loaded/a1', { sub: 'u1' })).status).toBe(403);
    });
  });

  describe('request input is not a resource', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await boot({ enabled: true });
    });
    afterAll(() => t.close());
    const token = signHs({ sub: 'u1', tenantId: 'acme' });

    it('denies a rule whose "resource" is client-supplied, even if the attacker echoes their own id', async () => {
      const res = await t.request('/articles/untrusted?ownerId=u1', { token });
      expect(res.status).toBe(403);
    });

    it('allows it only with an explicit opt-in', async () => {
      expect((await t.request('/articles/untrusted-allowed?ownerId=u1', { token })).status).toBe(
        200,
      );
      expect(
        (await t.request('/articles/untrusted-allowed?ownerId=someone', { token })).status,
      ).toBe(403);
    });
  });

  describe('with a tenant resolver (header)', () => {
    let t: TestApp;
    beforeAll(async () => {
      t = await boot({ enabled: true, resolver: HeaderTenant });
    });
    afterAll(() => t.close());
    beforeEach(() => (seen.length = 0));
    const token = signHs({ sub: 'u1', tenantId: 'acme' });

    it("accepts a header that names the user's own tenant", async () => {
      const res = await t.request('/articles/loaded/a1', {
        token,
        headers: { 'x-tenant': 'acme' },
      });
      expect(res.status).toBe(200);
      expect(seen[0]?.tenant).toBe('acme');
    });

    it('rejects a header that names another tenant, before any loader runs', async () => {
      const res = await t.request('/articles/loaded/g1', {
        token,
        headers: { 'x-tenant': 'globex' },
      });
      expect(res.status).toBe(403);
      expect(seen).toHaveLength(0);
    });

    it('rejects a request that names no tenant', async () => {
      expect((await t.request('/articles/loaded/a1', { token })).status).toBe(403);
    });
  });

  describe('tenancy disabled', () => {
    it('does not apply tenant ownership checks', async () => {
      const t = await boot({ enabled: false });
      try {
        const res = await t.request('/articles/loaded/g1', { token: signHs({ sub: 'u1' }) });
        expect(res.status).toBe(200);
      } finally {
        await t.close();
      }
    });
  });
});
