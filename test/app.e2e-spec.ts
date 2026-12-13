import {
  Body,
  Controller,
  Delete,
  Get,
  Injectable,
  Param,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';
import { createHmac } from 'crypto';
import {
  AbilityFactory,
  AllowAuthenticated,
  AuthGuard,
  AuthModule,
  AuthorizationGuard,
  AuthorizationPolicy,
  AuthorizationContext,
  AuthService,
  Authorize,
  CheckAbility,
  CurrentUser,
  Permissions,
  Policy,
  Public,
  ResourceLoader,
  Resource,
  Roles,
  UserResolver,
} from '../src';
import { AbilityBuilder, createMongoAbility } from '@casl/ability';
import { bootApp, REFRESH_SECRET, SECRET, signHs, TestApp } from './helpers';

@Injectable()
class ArticlesDb {
  items: Record<string, { id: string; authorId: string }> = {
    '1': { id: '1', authorId: 'u1' },
    '2': { id: '2', authorId: 'u2' },
  };
}

@Injectable()
class ArticleLoader implements ResourceLoader {
  constructor(private readonly db: ArticlesDb) {}
  load(id: string) {
    return this.db.items[id];
  }
}

@Injectable()
class AppAbilityFactory implements AbilityFactory {
  constructor(private readonly db: ArticlesDb) {}
  createForUser(user: any) {
    expect(this.db).toBeInstanceOf(ArticlesDb); // dependency injection works inside the factory
    const { can, build } = new AbilityBuilder(createMongoAbility);
    can('read', 'Article');
    can('update', 'Article', { authorId: user.id });
    if (user.roles?.includes('admin')) can('delete', 'Article');
    return build();
  }
}

@Injectable()
class OwnerPolicy implements AuthorizationPolicy {
  constructor(private readonly db: ArticlesDb) {}
  evaluate(ctx: AuthorizationContext<any, any>) {
    return !!ctx.resource && this.db.items[ctx.resource.id]?.authorId === ctx.user.id;
  }
}

@Injectable()
class DbUserResolver implements UserResolver {
  resolve(identity: any) {
    if (identity.sub === 'blocked') return null;
    return { ...identity, roles: identity.sub === 'boss' ? ['admin'] : identity.roles };
  }
}

@Controller()
class DemoController {
  constructor(private readonly auth: AuthService) {}

  @Public() @Get('health') health() {
    return { ok: true };
  }
  @Get('no-rules') noRules() {
    return 'x';
  }
  @AllowAuthenticated() @Get('me') me(@CurrentUser() user: any, @CurrentUser('id') id: string) {
    return { id, roles: user.roles };
  }
  @Roles('admin') @Get('admin') admin() {
    return 'admin';
  }
  @Permissions('a', 'b') @Get('perms') perms() {
    return 'perms';
  }

  @Public()
  @Post('login')
  async login(@Body() body: { sub: string; roles?: string[] }) {
    return this.auth.generateTokens({ sub: body.sub, roles: body.roles ?? ['user'] });
  }

  @Public()
  @Post('refresh')
  async refresh(@Body() body: { refreshToken: string }) {
    return this.auth.refreshTokens(body.refreshToken);
  }

  @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
  @Authorize({ action: 'update', subject: 'Article' })
  @Patch('articles/:id')
  update(@Param('id') id: string) {
    return { updated: id };
  }

  @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
  @CheckAbility({ action: 'delete', subject: 'Article' })
  @Delete('articles/:id')
  remove(@Param('id') id: string) {
    return { deleted: id };
  }

  @Authorize({ action: 'read', subject: 'Article' }) @Get('articles') list() {
    return [];
  }

  // condition without a resource must fail closed
  @Authorize({ allOf: [{ permission: 'x' }, { condition: { authorId: '$user.id' } }] })
  @Get('cond-no-resource')
  condNoResource() {
    return 'x';
  }

  // ownership via a condition with a loaded resource
  @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
  @Authorize({ condition: { authorId: '$user.id' } })
  @Get('owned/:id')
  owned(@Param('id') id: string) {
    return { id };
  }

  @Authorize({ anyOf: [{ role: 'admin' }, { permission: 'p' }] }) @Get('any-of') anyOf() {
    return 'x';
  }
  @Authorize({}) @Get('empty-rule') emptyRule() {
    return 'x';
  }

  @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
  @Policy(OwnerPolicy)
  @Get('policy/:id')
  policy(@Param('id') id: string) {
    return { id };
  }
}

const providers = [ArticlesDb, ArticleLoader, AppAbilityFactory, OwnerPolicy, DbUserResolver];

const hsConfig = {
  authentication: {
    globalGuard: true,
    jwt: { secret: SECRET, issuer: 'neiore-test', refreshToken: { secret: REFRESH_SECRET } },
  },
  authorization: { enabled: true, globalGuard: true, abilityFactory: AppAbilityFactory },
};

describe('AuthModule.forRoot with global guards (HS256)', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [AuthModule.forRoot(hsConfig)],
      controllers: [DemoController],
      providers,
    });
  });
  afterAll(() => t.close());

  const token = (claims = {}, options = {}) => signHs(claims, { issuer: 'neiore-test', ...options });

  describe('authentication', () => {
    it('lets @Public() routes through', async () => {
      expect((await t.request('/health')).status).toBe(200);
    });
    it('returns 401 without a token', async () => {
      expect((await t.request('/me')).status).toBe(401);
    });
    it('accepts a valid token and injects the user', async () => {
      const res = await t.request('/me', { token: token() });
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ id: 'u1', roles: ['user'] });
    });
    it('rejects an expired token', async () => {
      expect((await t.request('/me', { token: token({}, { expiresIn: -10 }) })).status).toBe(401);
    });
    it('rejects a token signed with another secret', async () => {
      expect(
        (await t.request('/me', { token: signHs({}, { issuer: 'neiore-test' }, 'x'.repeat(40)) }))
          .status,
      ).toBe(401);
    });
    it('rejects a token from another issuer', async () => {
      expect((await t.request('/me', { token: signHs({}, { issuer: 'evil' }) })).status).toBe(401);
    });
    it('rejects an alg=none token', async () => {
      const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const forged = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: 'u1', roles: ['admin'], iss: 'neiore-test', exp: 9999999999 })}.`;
      expect((await t.request('/admin', { token: forged })).status).toBe(401);
    });
    it('rejects a token using another HMAC algorithm', async () => {
      const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const head = b64({ alg: 'HS512', typ: 'JWT' });
      const body = b64({ sub: 'u1', iss: 'neiore-test', exp: 9999999999 });
      const sig = createHmac('sha512', SECRET).update(`${head}.${body}`).digest('base64url');
      expect((await t.request('/me', { token: `${head}.${body}.${sig}` })).status).toBe(401);
    });
    it('rejects a token without subject', async () => {
      expect((await t.request('/me', { token: token({ sub: undefined }) })).status).toBe(401);
    });
    it('does not let a claim override the user id', async () => {
      const res = await t.request('/me', { token: token({ id: 'attacker' }) });
      expect(res.body.id).toBe('u1');
    });
  });

  describe('tokens', () => {
    it('issues an access/refresh pair that works end to end', async () => {
      const login = await t.request('/login', { method: 'POST', body: { sub: 'u9' } });
      expect(login.status).toBe(201);
      expect((await t.request('/me', { token: (login.body as any).accessToken })).body.id).toBe(
        'u9',
      );

      const refreshed = await t.request('/refresh', {
        method: 'POST',
        body: { refreshToken: (login.body as any).refreshToken },
      });
      expect(refreshed.status).toBe(201);
      expect((await t.request('/me', { token: (refreshed.body as any).accessToken })).status).toBe(
        200,
      );
    });
    it('refuses a refresh token as an access token and vice versa', async () => {
      const { body } = await t.request('/login', { method: 'POST', body: { sub: 'u9' } });
      expect((await t.request('/me', { token: (body as any).refreshToken })).status).toBe(401);
      expect(
        (
          await t.request('/refresh', {
            method: 'POST',
            body: { refreshToken: (body as any).accessToken },
          })
        ).status,
      ).toBe(401);
    });
  });

  describe('authorization (fail-closed)', () => {
    it('denies authenticated routes that declare no rules', async () => {
      expect((await t.request('/no-rules', { token: token() })).status).toBe(403);
    });
    it('allows @AllowAuthenticated() routes', async () => {
      expect((await t.request('/me', { token: token() })).status).toBe(200);
    });
    it('checks roles', async () => {
      expect((await t.request('/admin', { token: token() })).status).toBe(403);
      expect((await t.request('/admin', { token: token({ roles: ['admin'] }) })).status).toBe(200);
    });
    it('requires every permission', async () => {
      expect((await t.request('/perms', { token: token({ permissions: ['a'] }) })).status).toBe(
        403,
      );
      expect(
        (await t.request('/perms', { token: token({ permissions: ['a', 'b'] }) })).status,
      ).toBe(200);
    });
    it('supports type-level CASL checks', async () => {
      expect((await t.request('/articles', { token: token() })).status).toBe(200);
    });
    it('enforces ownership through CASL conditions on a loaded resource', async () => {
      expect((await t.request('/articles/1', { method: 'PATCH', token: token() })).status).toBe(
        200,
      );
      expect((await t.request('/articles/2', { method: 'PATCH', token: token() })).status).toBe(
        403,
      );
      expect((await t.request('/articles/404', { method: 'PATCH', token: token() })).status).toBe(
        404,
      );
    });
    it('supports @CheckAbility with a loaded resource', async () => {
      expect((await t.request('/articles/1', { method: 'DELETE', token: token() })).status).toBe(
        403,
      );
      expect(
        (await t.request('/articles/1', { method: 'DELETE', token: token({ roles: ['admin'] }) }))
          .status,
      ).toBe(200);
    });
    it('denies a condition when there is no resource', async () => {
      expect(
        (await t.request('/cond-no-resource', { token: token({ permissions: ['x'] }) })).status,
      ).toBe(403);
    });
    it('evaluates $user placeholders against the loaded resource', async () => {
      expect((await t.request('/owned/1', { token: token() })).status).toBe(200);
      expect((await t.request('/owned/2', { token: token() })).status).toBe(403);
    });
    it('supports anyOf', async () => {
      expect((await t.request('/any-of', { token: token() })).status).toBe(403);
      expect((await t.request('/any-of', { token: token({ permissions: ['p'] }) })).status).toBe(
        200,
      );
    });
    it('denies empty rules', async () => {
      expect((await t.request('/empty-rule', { token: token({ roles: ['admin'] }) })).status).toBe(
        403,
      );
    });
    it('resolves policy classes with dependency injection', async () => {
      expect((await t.request('/policy/1', { token: token() })).status).toBe(200);
      expect((await t.request('/policy/2', { token: token() })).status).toBe(403);
    });
  });
});

describe('AuthModule.forRootAsync + userResolver', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRootAsync({
          useFactory: () => ({
            authentication: {
              globalGuard: true,
              jwt: { secret: SECRET },
              userResolver: DbUserResolver,
            },
            authorization: { enabled: true, globalGuard: true, abilityFactory: AppAbilityFactory },
          }),
        }),
      ],
      controllers: [DemoController],
      providers,
    });
  });
  afterAll(() => t.close());

  it('registers the JWT strategy and global guards', async () => {
    expect((await t.request('/me')).status).toBe(401);
    expect((await t.request('/me', { token: signHs() })).status).toBe(200);
    expect((await t.request('/no-rules', { token: signHs() })).status).toBe(403);
  });
  it('maps identities through the user resolver', async () => {
    expect((await t.request('/admin', { token: signHs({ sub: 'boss' }) })).status).toBe(200);
    expect((await t.request('/me', { token: signHs({ sub: 'blocked' }) })).status).toBe(401);
  });
});

describe('per-route guards (no global guards)', () => {
  @Controller('manual')
  @UseGuards(AuthGuard, AuthorizationGuard)
  class ManualController {
    @Roles('admin') @Get() get() {
      return 'ok';
    }
  }
  @Controller('authn-only')
  @UseGuards(AuthGuard)
  class AuthnOnlyController {
    @Get() get() {
      return 'ok';
    }
  }

  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: { jwt: { secret: SECRET } },
          authorization: { enabled: true },
        }),
      ],
      controllers: [ManualController, AuthnOnlyController, DemoController],
      providers,
    });
  });
  afterAll(() => t.close());

  it('works with @UseGuards(AuthGuard) from the application module', async () => {
    expect((await t.request('/authn-only')).status).toBe(401);
    expect((await t.request('/authn-only', { token: signHs() })).status).toBe(200);
  });
  it('works with @UseGuards(AuthGuard, AuthorizationGuard)', async () => {
    expect((await t.request('/manual')).status).toBe(401);
    expect((await t.request('/manual', { token: signHs() })).status).toBe(403);
    expect((await t.request('/manual', { token: signHs({ roles: ['admin'] }) })).status).toBe(200);
  });
  it('does not protect routes that have no guard', async () => {
    expect((await t.request('/health')).status).toBe(200);
    expect((await t.request('/no-rules')).status).toBe(200);
  });
});

describe('authorization.defaultBehavior = allow-authenticated', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({
      imports: [
        AuthModule.forRoot({
          authentication: { globalGuard: true, jwt: { secret: SECRET } },
          authorization: {
            enabled: true,
            globalGuard: true,
            defaultBehavior: 'allow-authenticated',
          },
        }),
      ],
      controllers: [DemoController],
      providers,
    });
  });
  afterAll(() => t.close());

  it('lets authenticated users reach routes without rules', async () => {
    expect((await t.request('/no-rules', { token: signHs() })).status).toBe(200);
    expect((await t.request('/no-rules')).status).toBe(401);
  });
  it('still denies when there is no ability factory (default ability denies everything)', async () => {
    expect((await t.request('/articles', { token: signHs() })).status).toBe(403);
  });
});
