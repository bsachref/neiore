# Architecture

## Layout

```
src/
├── auth/                 AuthModule (forRoot / forRootAsync), AuthService (token issuing/refresh)
├── authentication/       Passport integration
│   ├── strategy.registrar.ts   registers all configured strategies at startup
│   ├── guards/                 AuthGuard, GlobalAuthGuard
│   └── strategies/             jwt (the only built-in strategy)
├── authorization/        CASL integration
│   ├── authorization.service.ts   rules, abilities, policies, tenancy, resource loading
│   ├── guards/                    AuthorizationGuard, GlobalAuthorizationGuard
│   └── decorators/                Roles, Permissions, Authorize, CheckAbility, Policy, Resource, ...
├── common/               decorators (Public, CurrentUser, UseStrategy), errors, types, utils
└── config/               configuration types + startup validation
```

## Module wiring

`AuthModule` is the only entry point. It is `@Global()` and:

1. validates the configuration (`validateConfig`) and provides it as `AUTH_MODULE_CONFIG` (also **exported**, so the guards used from the application's own modules can inject it);
2. imports `AuthenticationModule` (registers the strategies through `StrategyRegistrar`) and `AuthorizationModule` (provides `AuthorizationService`), and re-exports both;
3. registers two `APP_GUARD`s, `GlobalAuthGuard` then `GlobalAuthorizationGuard`. They always exist and decide at **runtime** from the validated configuration, which is why `globalGuard` works the same with `forRoot` and `forRootAsync`.

```mermaid
graph TD
  A[AppModule] --> B["AuthModule.forRoot / forRootAsync"]
  B --> C[validateConfig → AUTH_MODULE_CONFIG]
  B --> D[AuthenticationModule → StrategyRegistrar]
  B --> E[AuthorizationModule → AuthorizationService]
  B --> F[APP_GUARD: GlobalAuthGuard, GlobalAuthorizationGuard]
```

## Strategy registration

`StrategyRegistrar.onModuleInit` builds every enabled strategy from the resolved configuration and calls `passport.use(name, strategy)`:

- `jwt`: the only built-in strategy, fixed name;
- `authentication.strategies`: your classes (created with DI), instances, or `factory` functions that receive the shared `userResolver`. Provider packages can register their own strategies through this seam.

The `userResolver` (class resolved through `ModuleRef`, or instance) is handed to the JWT strategy and to `factory` registrations. Class/instance custom strategies do **not** receive it.

## Request flow

```mermaid
sequenceDiagram
  participant C as Client
  participant A as GlobalAuthGuard
  participant P as Passport strategy
  participant Z as GlobalAuthorizationGuard
  participant S as AuthorizationService
  C->>A: request
  A->>A: @Public()? (and no @UseStrategy) → skip
  A->>P: authenticate (default or @UseStrategy)
  P-->>A: user (after optional UserResolver) or 401
  A->>Z: request.user
  Z->>Z: tenancy check, collect metadata, deny if none (fail-closed)
  Z->>S: roles / permissions / @Authorize / @CheckAbility / @Policy
  S-->>Z: allow or 403
  Z->>C: controller runs
```

## Authorization model

- **Rule** = `{ role?, permission?, action?+subject?, condition? }`, all present criteria must hold; no criteria → deny.
- **Group** = own criteria AND `anyOf` AND `allOf`; empty groups deny.
- **Resource**: from `@Resource` (loader → entity, 404 when missing). CASL subjects are tagged on a **copy** of the entity so loaded objects are never mutated.
- **Ability**: created by your `AbilityFactory` (class via DI, or instance; may be async), cached per request and tenant. Without a factory (or in `custom` mode) the ability denies everything.
- **Policies**: classes reused from the container when registered, otherwise instantiated with DI; they must return exactly `true`.

## OAuth state and social sign-in

Not part of this package. OAuth 2.0, OpenID Connect, social providers (Google, Facebook, X), OAuth state/PKCE storage and the PostgreSQL/Redis persistence adapters ship in the commercial Professional edition, which registers its strategies through the `authentication.strategies` `factory` seam above.

## Extension points

Custom strategies (`authentication.strategies`), `UserResolver`, `AbilityFactory`, `AuthorizationPolicy`, `ResourceLoader` / `ResourceResolver`, `TenantResolver`.

## Not included (by design)

Session-based authentication, built-in social/OAuth2/OIDC providers and their state storage, a bundled refresh-token database (you supply a `RefreshTokenStore`), WebAuthn, SAML, login/callback controllers (applications decide routes and what to do after login).

## Extension entry point

`@neiore/core/extension` exposes the supported building blocks for provider packages: `NeiorePassportStrategy`, `buildOAuthIdentity`, `finalizeIdentity`, `fetchJsonProfile`, `getProviderCredentials`, `claimList`, `asStrategyOptions` and the registration types.
