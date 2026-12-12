# Architecture

## Layout

```
src/
├── auth/                 AuthModule (forRoot / forRootAsync), AuthService (token issuing/refresh)
├── authentication/       Passport integration
│   ├── strategy.registrar.ts   registers all configured strategies at startup
│   ├── guards/                 AuthGuard, GlobalAuthGuard
│   ├── state/                  CookieStateStore (state / PKCE / nonce without sessions)
│   └── strategies/             jwt, google, facebook, x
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

- `jwt`, `google`, `facebook`, `x`: fixed names;
- `authentication.strategies`: your classes (created with DI), instances, or `factory` functions that receive the shared `userResolver` and state-cookie options. Provider packages can register their own strategies through this seam.

The `userResolver` (class resolved through `ModuleRef`, or instance) is handed to every built-in strategy and to `factory` registrations. Class/instance custom strategies do **not** receive it.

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

## OAuth state

`CookieStateStore` implements the `store`/`verify` contract of `passport-oauth2` (state + PKCE verifier). The payload is stored in an HMAC-signed cookie with a 10-minute lifetime (key derived from `authentication.stateCookie.secret` or the provider client secret). The cookie is cleared by the callback, but clearing is client-side, so this is not strict replay prevention; `ServerStateStore` (selected with `authentication.stateStore`) is the replay-safe alternative: random handle, record in an `OAuthStateBackend` (`InMemoryStateBackend`, `RedisStateBackend` or your own), browser-binding cookie, atomic single use, expiry and caps. Extensions obtain the configured store from `StrategyFactoryContext.createStateStore`. Strategies may attach a small JSON context (for example an OIDC nonce) through the `STATE_CONTEXT` request key; it is signed into the cookie and restored on the callback.

## Extension points

Custom strategies (`authentication.strategies`), `UserResolver`, `AbilityFactory`, `AuthorizationPolicy`, `ResourceLoader` / `ResourceResolver`, `TenantResolver`.

## Not included (by design)

Session-based authentication, a bundled refresh-token database (you supply a `RefreshTokenStore`), WebAuthn, SAML, login/callback controllers (applications decide routes and what to do after login).

## Extension entry point

`@neiore/core/extension` exposes the supported building blocks for provider packages: `CookieStateStore`, `STATE_CONTEXT`, `buildOAuthIdentity`, `finalizeIdentity`, `fetchJsonProfile`, `claimList` and the registration types.
