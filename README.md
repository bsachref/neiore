# @neiore/core — Neiore

Authentication and authorization for NestJS, built on **Passport** and **CASL**. One module, declarative decorators, secure defaults.

- **Authentication**: JWT (HS/RS/ES/PS, JWKS with key rotation), refresh tokens, and your own Passport strategies.
- **Authorization**: roles, permissions, CASL abilities, ownership conditions, resource loaders, custom policies, multi-tenancy.
- **Secure by default**: authorization is **fail-closed**, algorithms are pinned, configuration is validated at startup.

Requires Node.js 22+ (see docs/NODE_SUPPORT_POLICY.md). The package plugs into your NestJS 11 or 12 application: `@nestjs/common`, `@nestjs/core`, `@nestjs/passport`, `passport`, `@casl/ability`, `reflect-metadata` and `rxjs` are peer dependencies, so your app and this package share a single copy of each (npm 7+ and pnpm install any missing peer automatically, so `npm install @neiore/core` is all you need). `jsonwebtoken`, `jwks-rsa`, `passport-jwt` and the `@types/passport*` typings are regular dependencies. The HTTP platform (`@nestjs/platform-express`) is the one your application already uses.

> **Edition boundary.** This package ships JWT, refresh tokens, custom Passport strategies and authorization only. Built-in social sign-in (Google, Facebook, X), generic OAuth 2.0, OpenID Connect, OAuth state storage and the PostgreSQL/Redis persistence adapters are part of the commercial Professional edition (and Enterprise), which extends this core. Implement `RefreshTokenStore` yourself, or use the Professional adapters.

## Installation

```bash
npm install @neiore/core
```

## Quick start

The module is built from independent building blocks: pick the authentication method(s) you need, then layer the authorization features on top. **You can use any single capability on its own, or combine several as your requirements demand** — for example, JWT + refresh tokens for a web app, or roles + multi-tenancy for a B2B SaaS.

The examples below are minimal; the [Authentication](#authentication) and [Authorization](#authorization) sections cover every option in detail.

### Base setup

```ts
// app.module.ts
import { Module } from '@nestjs/common';
import { AuthModule } from '@neiore/core';
import { AppAbilityFactory } from './ability.factory';

@Module({
  imports: [
    AuthModule.forRoot({
      authentication: {
        globalGuard: true, // every route needs a valid token unless marked @Public()
      },
      authorization: {
        enabled: true,
        globalGuard: true, // every route needs declared rules (fail-closed)
        abilityFactory: AppAbilityFactory,
      },
    }),
  ],
  providers: [AppAbilityFactory], // optional: register it to let it inject services
})
export class AppModule {}
```

```ts
// ability.factory.ts
import { Injectable } from '@nestjs/common';
import { AbilityBuilder, createMongoAbility } from '@casl/ability';
import { AbilityFactory } from '@neiore/core';

@Injectable()
export class AppAbilityFactory implements AbilityFactory {
  constructor(private readonly db: DbService) {} // dependency injection works

  createForUser(user: { id: string; roles?: string[] }) {
    const { can, build } = new AbilityBuilder(createMongoAbility);
    can('read', 'Article');
    can('update', 'Article', { authorId: user.id });
    if (user.roles?.includes('admin')) can('manage', 'all');
    return build();
  }
}
```

```ts
// articles.controller.ts
import { Controller, Get, Patch, Param } from '@nestjs/common';
import { Authorize, Resource, Roles, Public, AllowAuthenticated, CurrentUser } from '@neiore/core';

@Controller('articles')
export class ArticlesController {
  @Public() @Get('health') health() { return { ok: true }; }

  @AllowAuthenticated() @Get('me')
  me(@CurrentUser() user: AuthenticatedUser) { return user; }

  @Authorize({ action: 'read', subject: 'Article' }) @Get()
  list() { /* ... */ }

  // The loader fetches the article so CASL can check `authorId` against the user.
  @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
  @Authorize({ action: 'update', subject: 'Article' })
  @Patch(':id')
  update(@Param('id') id: string) { /* ... */ }

  @Roles('admin') @Get('admin-only')
  adminOnly() { /* ... */ }
}
```

### Authentication capabilities

Each of the following is optional and independent — enable the ones you need:

- **JWT tokens** (HS/RS/ES/PS algorithms, issuer/audience/clock-tolerance validation, JWKS with key rotation) plus optional refresh tokens with rotation and revocation.
- **Custom Passport strategies** — API keys, mTLS, OAuth providers, anything Passport supports.
- **User resolver** — turn the raw identity (JWT claims or a strategy profile) into your own user entity, with DI.
- **Global or per-route guards** — protect everything, or opt routes in with `@UseGuards(AuthGuard)`.

```ts
// JWT: issues and verifies access tokens; optional refresh tokens
jwt: {
  algorithm: 'HS256',            // default; also HS384/512, RS*, ES*, PS*
  secret: process.env.JWT_SECRET, // HMAC only, at least 32 characters
  expiresIn: '15m',
  issuer: 'https://api.example.com',   // verified when set
  audience: 'my-app',                  // verified when set
  refreshToken: { secret: process.env.JWT_REFRESH_SECRET, expiresIn: '7d' },
}
```

```ts
// Custom strategies, then select with @UseStrategy('name')
authentication: { strategies: [{ name: 'api-key', strategy: ApiKeyStrategy }] }

// User resolver: identity -> your user (class with DI, or instance)
authentication: { userResolver: DbUserResolver }
```

Issue tokens after a login with `AuthService` (`generateTokens`, `refreshTokens`, `revokeRefreshToken` — see [JWT](#jwt)).

### Authorization capabilities

All fail closed. Layer any combination of these on routes:

- **Roles** (`@Roles('admin')`) — user needs any of the listed roles.
- **Permissions** (`@Permissions('x', 'y')`) — user needs all listed permissions.
- **CASL abilities** (`@CheckAbility`, or an `AbilityFactory` for custom logic).
- **Declarative rules** (`@Authorize`) — `role`, `permission`, `action`+`subject`, `condition`, plus `anyOf`/`allOf` composition.
- **Policies** (`@Policy`) — custom async checks with DI.
- **Resources** (`@Resource`) — load the entity (via params, body, or a resolver) so ownership/attribute conditions can be enforced.
- **Multi-tenancy** — tenant resolver + automatic tenant match against the user.
- **Programmatic checks** — `AuthorizationService.can()` / `assertCan()` anywhere in your code.

```ts
// Compose rules: anyOf / allOf, conditions referencing the user
@Authorize({ anyOf: [{ role: 'admin' }, { action: 'update', subject: 'Article' }] })
@Authorize({ allOf: [{ permission: 'article.update' }, { condition: { authorId: '$user.id' } }] })
```

```ts
// Multi-tenancy: deny when the tenant is missing or mismatched
// authorization: { tenancy: { enabled: true, resolver: HeaderTenantResolver, userProperty: 'tenantId' } }
```

The sections below document each capability in full, including async configuration (`forRootAsync`), configuration validation, and the complete API reference.

## Guards

| Setup | How |
|---|---|
| Everything protected | `authentication.globalGuard: true` and `authorization.globalGuard: true` |
| Per controller/route | `@UseGuards(AuthGuard, AuthorizationGuard)` |

Both global guards are always registered and read the configuration at runtime, so `globalGuard` also works with `forRootAsync`. The authentication guard runs first.

- `@Public()`: skips authentication and authorization (routes that need no token).
- `@Public()` together with `@UseStrategy('x')` and `@UseGuards(AuthGuard)`: a **login endpoint**. It is exempt from the global guard but still runs the strategy (see [Custom strategies](#custom-strategies)).
- `@UseStrategy('jwt', 'api-key')`: choose the strategy (or several, first success wins). Default: `authentication.defaultStrategy`.
- Authentication failures always return **401**; authorization failures return **403**.

## Authentication

This part covers **proving who the caller is**: issuing and verifying credentials (JWT access/refresh tokens), plugging in your own Passport strategies, and resolving the resulting identity into your user entity.

### JWT

```ts
jwt: {
  algorithm: 'HS256',            // default; also HS384/512, RS*, ES*, PS*
  secret: process.env.JWT_SECRET, // HMAC only, at least 32 characters
  expiresIn: '15m',
  issuer: 'https://api.example.com',   // verified when set
  audience: 'my-app',                  // verified when set
  clockTolerance: 5,                   // seconds
  refreshToken: { secret: process.env.JWT_REFRESH_SECRET, expiresIn: '7d' },
}
```

Asymmetric keys:

```ts
jwt: { algorithm: 'RS256', publicKey: process.env.JWT_PUBLIC_KEY, privateKey: process.env.JWT_PRIVATE_KEY }
// or verify tokens issued elsewhere with a JWKS endpoint (cached, rate limited, supports rotation):
jwt: { algorithm: 'RS256', jwksUri: 'https://idp.example.com/.well-known/jwks.json', issuer: '...' }
```

The accepted algorithm is **pinned** to the configured one, so `alg: none` and HS/RS algorithm-confusion tokens are rejected. `privateKey` is only needed to *issue* tokens.

Issue and refresh tokens with `AuthService`:

```ts
@Injectable()
export class SessionService {
  constructor(private readonly auth: AuthService) {}

  login(user: User) {
    return this.auth.generateTokens({ sub: user.id, roles: user.roles }); // { accessToken, refreshToken? }
  }
  refresh(refreshToken: string) {
    // optional callback reloads claims (roles...) from your database
    return this.auth.refreshTokens(refreshToken, async (claims) => ({ ...claims, roles: await this.rolesOf(claims.sub) }));
  }
}
```

Refresh tokens are signed with their own secret (HS256), carry `token_use: 'refresh'` and are refused as access tokens. By default they are stateless. Configure `authentication.refreshTokenStore` to persist token IDs, atomically rotate each refresh token once, and support revocation.

The store contract is exported as `RefreshTokenStore`:

```ts
interface RefreshTokenStore {
  store(tokenId: string, subject: string, expiresAtSeconds: number): void | Promise<void>;
  consume(tokenId: string, subject: string): boolean | Promise<boolean>; // must be atomic
  revoke(tokenId: string, subject: string): void | Promise<void>;
}
```

Implement it with shared persistence (for example, a database transaction or Redis atomic operation) when running multiple app instances. An in-memory implementation is only suitable for tests or single-process development. `AuthService.revokeRefreshToken(token)` is available when the store is configured.

### User resolver

Turn the identity produced by a strategy into your own user. Receives `{ id, email, name, provider, profile }` for custom strategies and the verified claims for JWT. Return `null` to reject.

```ts
@Injectable()
export class DbUserResolver implements UserResolver {
  constructor(private readonly users: UsersService) {}
  async resolve(identity: AuthenticatedUser) {
    return this.users.findOrCreateByProvider(identity.provider ?? 'jwt', identity.id);
  }
}
// authentication: { userResolver: DbUserResolver }   // class (DI) or instance
```

### Custom strategies

```ts
authentication: { strategies: [{ name: 'api-key', strategy: ApiKeyStrategy }] } // class (DI) or instance
// or build it from the shared module context (the user resolver):
authentication: { strategies: [{ name: 'corp', factory: ({ userResolver }) => new CorpStrategy(userResolver) }] }
// then: @UseStrategy('api-key')
```

## Authorization

This part covers **deciding what an authenticated caller may do**: roles, permissions, CASL abilities, declarative rules, policies, resource loading, multi-tenancy and programmatic checks. Everything fails closed.

Everything **fails closed**: a rule with no criteria, an incomplete `action`/`subject` pair, or a `condition` with no resource all deny. A route with no authorization metadata is denied unless it uses `@AllowAuthenticated()` / `@Public()` or you set `authorization.defaultBehavior: 'allow-authenticated'`.

| Decorator | Meaning |
|---|---|
| `@Roles('a', 'b')` | user has **any** of the roles |
| `@Permissions('x', 'y')` | user has **all** permissions |
| `@CheckAbility({ action, subject }, ...)` | CASL ability allows every listed action |
| `@Authorize(rule \| { anyOf }, { allOf })` | declarative rules (below) |
| `@Policy(PolicyClass, ...)` | every policy returns `true` |
| `@Resource(...)` | where the resource comes from |
| `@AllowAuthenticated()` | any authenticated user |

```ts
@Authorize({ action: 'read', subject: 'Article' })
@Authorize({ anyOf: [{ role: 'admin' }, { action: 'update', subject: 'Article' }] })
@Authorize({ allOf: [{ permission: 'article.update' }, { condition: { authorId: '$user.id' } }] })
```

A rule's criteria (`role`, `permission`, `action`+`subject`, `condition`) are ANDed. `condition` values may reference the user (`$user.id`, `$user.org.id`).

### Resources

```ts
@Resource({ source: 'params', property: 'id', loader: ArticleLoader }) // loads the entity (404 if missing)
@Resource({ source: 'params', property: 'id' })                       // resource = { id: '5' } (no loading)
@Resource({ resolver: MyResolver })                                   // full control
```

```ts
@Injectable()
export class ArticleLoader implements ResourceLoader {
  constructor(private readonly articles: ArticlesService) {}
  load(id: string) { return this.articles.findOne(id); }
}
```

With a resource, CASL is evaluated against that entity (`can('update', 'Article', { authorId: user.id })` becomes an ownership check). Without one, the check is type-level.

### Policies

```ts
@Injectable()
class IsOwnerPolicy implements AuthorizationPolicy {
  constructor(private readonly articles: ArticlesService) {}
  async evaluate({ user, resource }: AuthorizationContext) { return resource.authorId === user.id; }
}
@Policy(IsOwnerPolicy) // class (DI) or instance
```

Classes registered as providers in your module are reused; otherwise they are instantiated with injection from the auth module's scope (global modules).

### Multi-tenancy

```ts
authorization: { enabled: true, tenancy: { enabled: true } }                          // tenant = the user's own
authorization: { enabled: true, tenancy: { enabled: true, resolver: HeaderTenantResolver } } // request must name it
```

The tenant always comes from the authenticated user (`user.tenantId`, or `userProperty`). A resolver only states which tenant the request addresses (header, subdomain, path) and must equal the user's tenant, otherwise 403; nothing in the body, query or headers can widen access. The tenant is passed to the ability factory, to policies and to resource loaders (`load(id, context, { tenant, user })`).

Resources are fail-closed: `@Resource({ source })` without a loader is denied (request input is not a trusted resource) unless you set `allowUntrustedInput: true`. With tenancy enabled a loaded entity must carry the owning tenant (`resourceProperty`, default `tenantId`): another tenant's entity is reported as 404, an entity without an owner is a 403; use `tenantScoped: false` only for deliberately shared resources. Loaders should still scope their query by the tenant they receive.

### Programmatic checks

```ts
await authorizationService.can(user, 'update', article);       // boolean
await authorizationService.assertCan(user, 'update', article); // throws 403
```

## Async configuration

```ts
AuthModule.forRootAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    authentication: { globalGuard: true, jwt: { secret: config.getOrThrow('JWT_SECRET') } },
  }),
})
```

## Configuration validation

The configuration is validated when the application boots. Unknown options (typos), weak secrets (< 32 chars), missing keys, reserved or duplicate strategy names, a refresh secret equal to the access secret, and HTTP callbacks in production all raise a clear error. Classes and instances you pass (ability factories, resolvers) are never cloned.

## API reference

**Module/services**: `AuthModule.forRoot / forRootAsync`, `AuthService` (`generateTokens`, `verifyRefreshToken`, `refreshTokens`), `AuthorizationService` (`can`, `assertCan`, `createAbility`, ...).
**Guards**: `AuthGuard`, `AuthorizationGuard`.
**Decorators**: `Public`, `UseStrategy`, `CurrentUser`, `Roles`, `Permissions`, `Authorize`, `CheckAbility`, `Policy`, `Resource`, `AllowAuthenticated`.
**Interfaces**: `AbilityFactory`, `UserResolver`, `AuthorizationPolicy`, `ResourceLoader`, `ResourceResolver`, `TenantResolver`.
**Errors**: `AuthenticationRequiredException`, `AuthenticationFailedException`, `InvalidTokenException`, `AuthorizationDeniedException`, `InsufficientPermissionsException`.

## More

- [Architecture](./docs/architecture.md)
- [Security](./docs/security.md)
- [Changelog](./CHANGELOG.md) · [Contributing](./CONTRIBUTING.md)

## License

MIT
