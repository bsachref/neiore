# Security

What the library enforces, what it leaves to you, and how to configure it safely. This describes technical controls only; it is not a certification or compliance claim.

## Enforced by the library

### JWT
- The accepted algorithm is pinned to `jwt.algorithm`; `none` and algorithm-confusion tokens (for example HS256 signed with an RSA public key) are rejected (end-to-end tests).
- Signature, expiry, and `issuer` / `audience` (when configured) are verified. **With `jwksUri`, `issuer` and `audience` are mandatory** (otherwise a token minted by the same key set for another service would be accepted), and the URI must be HTTPS (plain HTTP only for loopback).
- HMAC secrets must be at least 32 characters with at least 5 distinct characters. `clockTolerance` is limited to 300 s.
- Asymmetric keys via `publicKey` or `jwksUri` (cached, rate-limited, supports rotation; unknown `kid` is rejected).
- A token without a string `sub` is rejected; `id` always comes from `sub`.
- Role and permission claims are normalized: only strings and arrays of strings count, and a string is compared exactly (never as a substring).

### Refresh tokens
- Separate secret (strength-checked for every access-token algorithm; must differ from the access secret). Refresh tokens are always HS256.
- **Absolute session lifetime** (`refreshToken.absoluteExpiresIn`, default 30d): rotation never extends a session past it.
- With a `refreshTokenStore`: single-use rotation, explicit revocation, and **reuse detection**: presenting an already-used token revokes the freshly issued pair and, if the store implements `revokeFamily`, the whole family. A new pair is issued before the old token is consumed, so a failure while issuing never burns the caller's token.
- Without a store, refresh tokens are stateless and reusable until expiry. Production deployments should configure a shared persistent store whose `consume` is atomic across instances.
- Unless you pass `transform`, rotation copies claims (roles, permissions) from the old token. Reload them from your database in `transform` so privilege changes take effect.

### Social login and OAuth 2.0/OIDC
Not part of this package.

### Authorization
- **Fail-closed**: routes without authorization metadata are denied, rules with no criteria deny, conditions without a resource deny, incomplete `action`/`subject` pairs deny, the default ability denies everything.
- Roles and permissions come from the authenticated user, never from request input.
- Tenancy (when enabled): the tenant is the authenticated user's; a resolver-supplied tenant must equal it (403 otherwise). Loaders and resolvers receive that trusted tenant. Loaded entities must carry the same tenant (404 for another tenant's entity, 403 when no owner is recorded) unless the route sets `tenantScoped: false`.
- `@Resource({ source })` without a loader is denied unless `allowUntrustedInput: true`.
- The per-request ability cache is keyed by request, tenant **and user**.
- Authentication problems are 401 with a generic message; the cause is logged server-side only.

### Configuration
Validated at startup: unknown options, weak secrets, missing keys, reserved/duplicate strategy names, insecure `jwksUri`, HTTP callbacks in production.

## Your responsibilities

- Secrets from the environment or a secret manager; never commit them.
- Prefer asymmetric keys or a JWKS endpoint when several services verify tokens.
- Short access tokens (15 minutes); configure `refreshTokenStore` (with `revokeFamily`) for refresh tokens.
- Use a `loader` (or `resolver`) that fetches the real entity for any ownership check, and scope its query by the `tenant` it receives. Without one, `@Resource({ source })` now denies the request.
- Provider tokens are non-enumerable on the identity (`getProviderCredentials(user)` reads them) and are not serialized by default; still don't expose the raw `profile` to clients.
- HTTPS/HSTS at your edge.
- Rate limiting and lockout on login/refresh endpoints (for example `@nestjs/throttler`).
- Neiore registers its strategies on a Passport instance owned by each module, so several applications or modules can coexist in one process, and a stopped application removes its strategies. A custom strategy *class* that extends `@nestjs/passport`'s `PassportStrategy` still registers itself on the global singleton when constructed; extend `NeiorePassportStrategy` instead to keep it isolated. Strategies an application registered itself with `passport.use` are not visible to `AuthGuard`; register them through `authentication.strategies`.
- Don't log tokens, secrets or profiles.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private "Report a vulnerability" (Security tab) on the repository, and allow time for a fix before disclosure.

## References

[OWASP Top 10](https://owasp.org/www-project-top-ten/) · [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725) · [OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics) · [CASL](https://casl.js.org/)
