# Changelog

## Unreleased (Phase 20 edition realignment)

### Removed (moved to the commercial Professional edition)
Community now ships JWT, refresh tokens, custom Passport strategies and authorization only. The following moved to the commercial Professional edition (same names, new import path — see the repository upgrade guide):

- Built-in social strategies and configuration: Google, Facebook, X (`authentication.social`, `stateCookie`, `stateStore` options removed; `google`/`facebook`/`x` are no longer reserved strategy names).
- OAuth state/PKCE storage: `CookieStateStore`, `ServerStateStore`, `InMemoryStateBackend`, `RedisStateBackend`, `STATE_CONTEXT`, `resolveStateStore` and the related `/extension` exports.
- Persistence adapters: `PostgresRefreshTokenStore`, `RedisRefreshTokenStore` and the `refreshToken*Sql` helpers.
- Runtime dependencies `passport-google-oauth20`, `passport-facebook`, `passport-oauth2`, `ioredis` and `pg`.

`RefreshTokenStore` remains the Community abstraction; implement it yourself or use the Professional adapters. `StrategyFactoryContext` no longer carries state-cookie options (Professional builds its own state store). The `/extension` surface keeps `NeiorePassportStrategy`, `buildOAuthIdentity`, `finalizeIdentity`, `fetchJsonProfile`, `getProviderCredentials`, `claimList`, `asStrategyOptions` and the registration types. JWT, refresh tokens, guards, decorators and all authorization behaviour are unchanged.

## Unreleased (Phase 12 security hardening)

### Behaviour changes (security fixes; review before upgrading)
- **Access tokens must carry a valid `exp`.** Signed tokens without `exp` (or with `null`/string/non-positive `exp`, a non-numeric or far-future `iat`, or `exp` before `iat`) are now rejected. Previously they were accepted indefinitely. Tokens issued by `AuthService` are unaffected.
- **Production requires `jwt.issuer` and `jwt.audience`** for every algorithm and key source. Applications that cannot comply yet may set `jwt.allowMissingIssuerAudience: true` (documented exception). Outside `NODE_ENV=production` nothing changes.
- **Provider tokens are no longer enumerable on the normalized identity.** `user.oauth` is still readable but is not serialized/spread/logged. Use `getProviderCredentials(user)`. Code that relied on `res.json(req.user)` returning provider tokens must read them explicitly.
- **Production refresh tokens need a persistent store.** With `jwt.refreshToken` configured, `NODE_ENV=production` now requires `authentication.refreshTokenStore` (implementing `revokeFamily`), or the explicit exception `authentication.allowStatelessRefresh: true` (no single-use guarantee: tokens can be replayed until expiry). A failing store now yields 503 and no tokens. `AuthService.refreshRotationMode` reports `single-use` or `stateless`.
- **Production rejects known placeholder secrets** (e.g. `changeme...`, `your-secret...`, alphanumeric runs).
- `fetchJsonProfile` now enforces its size cap while streaming and aborts early.

### Added
- `getProviderCredentials()` (main entry point and `/extension`).
- `generateSecret()` (256-bit CSPRNG secret).


## 1.0.0 (first release)

Neiore Community.

- `AuthModule.forRoot` / `forRootAsync` with runtime-evaluated global guards.
- JWT (HS/RS/ES/PS, JWKS), refresh tokens with absolute session lifetime, rotation, reuse detection and revocation through an optional `RefreshTokenStore`.
- Google, Facebook and X login; custom Passport strategies, including `factory` registrations that receive the shared user resolver and state-cookie options.
- `@neiore/core/extension`: the supported surface used by the commercial editions.
- Fail-closed authorization: roles, permissions, CASL with resource loaders, policies, tenancy, per-request per-user ability cache.
- Server-side OAuth state store (`authentication.stateStore`) with atomic single use, browser binding, expiry and bounds; in-memory and Redis backends.
- Tenant-aware resource loading: trusted tenant passed to loaders/resolvers, tenant ownership enforced on loaded entities, request input rejected as a resource unless explicitly allowed, tenant derived from the authenticated user when no resolver is configured.
- Passport isolation: strategies live on a per-module Passport instance (no global singleton), removed on application shutdown; `NeiorePassportStrategy` for custom strategy classes.
- Startup configuration validation (weak secrets, insecure JWKS URI, callback URLs, mandatory issuer/audience with JWKS).
- Generic OAuth 2.0 and OpenID Connect are part of the commercial editions.
