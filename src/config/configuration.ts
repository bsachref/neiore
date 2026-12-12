import { Type } from '@nestjs/common';
import {
  AuthorizationMode,
  AuthStrategy,
  DefaultBehavior,
  AuthRequest,
  RefreshTokenStore,
} from '../common/types/auth.types';
import { RESERVED_STRATEGY_NAMES } from '../common/constants';
import type {
  UserResolver,
  CustomStrategyRegistration,
} from '../authentication/authentication.types';
import type { StateStoreConfig } from '../authentication/state/state-store.factory';
import type { AbilityFactory, TenantResolver } from '../authorization/authorization.types';
import { isKnownWeakSecret } from '../common/utils/secret.util';

export type JwtAlgorithm =
  | 'HS256'
  | 'HS384'
  | 'HS512'
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'ES256'
  | 'ES384'
  | 'ES512'
  | 'PS256'
  | 'PS384'
  | 'PS512';

export const SYMMETRIC_ALGORITHMS: readonly string[] = ['HS256', 'HS384', 'HS512'];
export const ASYMMETRIC_ALGORITHMS: readonly string[] = [
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
];
export const MIN_HMAC_SECRET_LENGTH = 32;
/** Upper bound for `jwt.clockTolerance`; larger values would effectively disable expiry checks. */
export const MAX_CLOCK_TOLERANCE_SECONDS = 300;

export interface JwtTokenConfig {
  secret: string;
  expiresIn?: string | number;
  /**
   * Refresh tokens only: absolute session lifetime. Rotation never extends a session beyond it.
   * Default `30d`.
   */
  absoluteExpiresIn?: string | number;
}

export interface JwtConfig {
  /** Signing/verification algorithm. `none` is never accepted. Default `HS256`. */
  algorithm?: JwtAlgorithm;
  /** HMAC secret (HMAC). At least 32 characters. */
  secret?: string;
  /** PEM public key used to verify tokens (RSA, ECDSA, RSA-PSS). */
  publicKey?: string;
  /** PEM private key used to sign tokens (RSA, ECDSA, RSA-PSS). Only needed by AuthService.generateTokens. */
  privateKey?: string;
  /** JWKS endpoint used to fetch verification keys (RSA, ECDSA, RSA-PSS), with caching and rotation. */
  jwksUri?: string;
  expiresIn?: string | number;
  issuer?: string;
  audience?: string;
  /** Clock skew tolerance in seconds when verifying exp/nbf. */
  clockTolerance?: number;
  /**
   * Production only: explicit, documented exception that lets the verifier run without `issuer`
   * and `audience` (token-confusion risk: any token signed with the same key is accepted).
   * Prefer configuring both. Ignored outside production, where they stay optional.
   */
  allowMissingIssuerAudience?: boolean;
  /** Overrides for the access token (secret/expiresIn). */
  accessToken?: JwtTokenConfig;
  /** Enables refresh tokens; must use a different secret than the access token. */
  refreshToken?: JwtTokenConfig;
}

export interface SocialProviderConfig {
  enabled: boolean;
  clientId?: string;
  clientSecret?: string;
  /** Facebook aliases of clientId / clientSecret. */
  appId?: string;
  appSecret?: string;
  callbackURL?: string;
  scope?: string[];
}

export interface AuthenticationConfig {
  defaultStrategy?: AuthStrategy | string;
  /** Registers AuthGuard globally; use @Public() to opt routes out. */
  globalGuard?: boolean;
  jwt?: JwtConfig;
  social?: {
    google?: SocialProviderConfig;
    facebook?: SocialProviderConfig;
    x?: SocialProviderConfig;
  };
  /** Maps/loads the application user from the normalized identity. Class (DI-resolved) or instance. */
  userResolver?: Type<UserResolver> | UserResolver;
  /** Your own Passport strategies (or provider registrations from a commercial edition package). */
  strategies?: CustomStrategyRegistration[];
  /** Options of the cookie that carries OAuth state/PKCE data between redirect and callback. */
  stateCookie?: {
    secure?: boolean;
    maxAgeSeconds?: number;
    /** Dedicated secret (>= 32 chars) used to sign state cookies. Defaults to the provider client secret. */
    secret?: string;
  };
  /**
   * Where OAuth state, PKCE verifier and nonce are kept. Default `{ mode: 'cookie' }` (stateless,
   * signed cookie). `{ mode: 'server', backend }` stores them server-side with single-use
   * consumption, browser binding and bounded outstanding records.
   */
  stateStore?: StateStoreConfig;
  /** Optional persistence adapter for single-use refresh-token rotation and revocation. */
  refreshTokenStore?: Type<RefreshTokenStore> | RefreshTokenStore;
  /**
   * Production only: accept refresh tokens WITHOUT a persistent store. Rotation is then stateless
   * and a refresh token can be replayed until it expires (no single-use guarantee, no reuse
   * detection, no server-side revocation). Explicit, documented exception.
   */
  allowStatelessRefresh?: boolean;
}

// Declared through a method signature so that functions typed with a framework request
// (`(req: express.Request) => ...`) are assignable (method parameters are bivariant).
type TenantResolverFn = {
  bivarianceHack(request: AuthRequest): string | undefined | Promise<string | undefined>;
}['bivarianceHack'];

export interface TenancyConfig {
  enabled: boolean;
  /** Resolves the current tenant from the request. Class (DI-resolved), instance or function. */
  resolver?: Type<TenantResolver> | TenantResolver | TenantResolverFn;
  /** User property holding the tenant the user belongs to (default `tenantId`). */
  userProperty?: string;
  /** Entity property holding the owning tenant, checked on loaded resources. Defaults to `userProperty`. */
  resourceProperty?: string;
}

export interface AuthorizationConfig {
  enabled?: boolean;
  /** Registers AuthorizationGuard globally (after the authentication guard). */
  globalGuard?: boolean;
  mode?: AuthorizationMode;
  /** Behaviour for routes without authorization metadata. Default `deny`. */
  defaultBehavior?: DefaultBehavior;
  /** Class (DI-resolved) or instance implementing AbilityFactory. */
  abilityFactory?: Type<AbilityFactory> | AbilityFactory;
  tenancy?: TenancyConfig;
}

export interface AuthModuleConfig {
  authentication?: AuthenticationConfig;
  authorization?: AuthorizationConfig;
}

export interface ValidatedAuthModuleConfig extends AuthModuleConfig {
  authentication: AuthenticationConfig & {
    defaultStrategy: string;
    globalGuard: boolean;
  };
  authorization: AuthorizationConfig &
    Required<Pick<AuthorizationConfig, 'enabled' | 'globalGuard' | 'mode' | 'defaultBehavior'>>;
}

function fail(message: string): never {
  throw new Error(`Configuration validation failed: ${message}`);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertObject(value: unknown, path: string): asserts value is Record<string, unknown> {
  if (!isPlainObject(value)) fail(`${path} must be an object`);
}

function assertKnownKeys(obj: Record<string, unknown>, allowed: string[], path: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(`${path}.${key} is not a known option`);
  }
}

function assertString(
  obj: Record<string, unknown>,
  key: string,
  path: string,
  required = false,
): void {
  const value = obj[key];
  if (value === undefined || value === null) {
    if (required) fail(`${path}.${key} is required`);
    return;
  }
  if (typeof value !== 'string' || value.length === 0)
    fail(`${path}.${key} must be a non-empty string`);
}

function assertBoolean(obj: Record<string, unknown>, key: string, path: string): void {
  if (obj[key] !== undefined && typeof obj[key] !== 'boolean')
    fail(`${path}.${key} must be a boolean`);
}

function assertStringArray(obj: Record<string, unknown>, key: string, path: string): void {
  const value = obj[key];
  if (value === undefined) return;
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    fail(`${path}.${key} must be an array of strings`);
  }
}

const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '::1', '[::1]'];

/** Distinct-character floor that rejects trivially weak secrets such as "aaaa...". */
const MIN_DISTINCT_SECRET_CHARS = 5;

function assertStrongSecret(secret: string, path: string): void {
  if (secret.length < MIN_HMAC_SECRET_LENGTH) {
    fail(`${path} must be at least ${MIN_HMAC_SECRET_LENGTH} characters`);
  }
  if (process.env.NODE_ENV === 'production' && isKnownWeakSecret(secret)) {
    // Never echo the value: only the config path is reported.
    fail(
      `${path} is a known weak or placeholder value; generate one with generateSecret() ` +
        '(256-bit CSPRNG output)',
    );
  }
  if (new Set(secret).size < MIN_DISTINCT_SECRET_CHARS) {
    fail(
      `${path} is too weak: use a random secret (at least ${MIN_DISTINCT_SECRET_CHARS} distinct characters)`,
    );
  }
}

function assertCallbackUrl(url: unknown, path: string): void {
  if (typeof url !== 'string' || url.length === 0) fail(`${path}.callbackURL is required`);
  const value = url as string;
  // An absolute path is resolved by Passport against the incoming request.
  if (value.startsWith('/') && !value.startsWith('//')) return;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return fail(`${path}.callbackURL must be an absolute http(s) URL or an absolute path`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    fail(`${path}.callbackURL must be an http(s) URL without credentials`);
  }
  if (
    process.env.NODE_ENV === 'production' &&
    parsed.protocol === 'http:' &&
    !LOOPBACK_HOSTS.includes(parsed.hostname)
  ) {
    fail(`${path}.callbackURL must use HTTPS in production`);
  }
}

function validateJwt(jwt: unknown): void {
  const path = 'authentication.jwt';
  assertObject(jwt, path);
  assertKnownKeys(
    jwt,
    [
      'algorithm',
      'secret',
      'publicKey',
      'privateKey',
      'jwksUri',
      'expiresIn',
      'issuer',
      'audience',
      'clockTolerance',
      'allowMissingIssuerAudience',
      'accessToken',
      'refreshToken',
    ],
    path,
  );
  for (const key of ['secret', 'publicKey', 'privateKey', 'jwksUri', 'issuer', 'audience']) {
    assertString(jwt, key, path);
  }
  if (
    jwt.expiresIn !== undefined &&
    typeof jwt.expiresIn !== 'string' &&
    typeof jwt.expiresIn !== 'number'
  ) {
    fail(`${path}.expiresIn must be a string or a number`);
  }
  if (
    jwt.clockTolerance !== undefined &&
    (typeof jwt.clockTolerance !== 'number' ||
      !Number.isFinite(jwt.clockTolerance) ||
      jwt.clockTolerance < 0 ||
      jwt.clockTolerance > MAX_CLOCK_TOLERANCE_SECONDS)
  ) {
    fail(
      `${path}.clockTolerance must be a number between 0 and ${MAX_CLOCK_TOLERANCE_SECONDS} seconds`,
    );
  }

  const algorithm = (jwt.algorithm as string | undefined) ?? 'HS256';
  const isSymmetric = SYMMETRIC_ALGORITHMS.includes(algorithm);
  if (!isSymmetric && !ASYMMETRIC_ALGORITHMS.includes(algorithm)) {
    fail(`${path}.algorithm "${algorithm}" is not supported`);
  }

  let accessSecret = jwt.secret as string | undefined;
  for (const name of ['accessToken', 'refreshToken'] as const) {
    const token = jwt[name];
    if (token === undefined) continue;
    assertObject(token, `${path}.${name}`);
    assertKnownKeys(
      token,
      name === 'refreshToken'
        ? ['secret', 'expiresIn', 'absoluteExpiresIn']
        : ['secret', 'expiresIn'],
      `${path}.${name}`,
    );
    assertString(token, 'secret', `${path}.${name}`, true);
    if (name === 'accessToken') accessSecret = token.secret as string;
  }

  if (isSymmetric) {
    if (!accessSecret) fail(`${path}.secret is required for ${algorithm}`);
    assertStrongSecret(accessSecret, `${path}.secret`);
    if (jwt.jwksUri) fail(`${path}.jwksUri can only be used with asymmetric algorithms`);
  } else if (!jwt.publicKey && !jwt.jwksUri) {
    fail(`${path}.publicKey or ${path}.jwksUri is required for ${algorithm}`);
  }

  if (jwt.jwksUri) {
    let uri: URL;
    try {
      uri = new URL(jwt.jwksUri as string);
    } catch {
      return fail(`${path}.jwksUri must be an absolute URL`);
    }
    const loopback = LOOPBACK_HOSTS.includes(uri.hostname);
    if (
      uri.username ||
      uri.password ||
      !(uri.protocol === 'https:' || (uri.protocol === 'http:' && loopback))
    ) {
      fail(
        `${path}.jwksUri must use HTTPS (plain HTTP is only accepted for loopback hosts) and no credentials`,
      );
    }
    // Without both claims, a token signed by the same key set for another service or audience
    // would be accepted (token confusion).
    if (!jwt.issuer || !jwt.audience) {
      fail(`${path}.issuer and ${path}.audience are required when ${path}.jwksUri is used`);
    }
  }

  // Production: issuer and audience must be pinned for every algorithm/key source, otherwise any
  // token signed with the same key for another service is accepted. Explicit opt-out only.
  if (process.env.NODE_ENV === 'production' && jwt.allowMissingIssuerAudience !== true) {
    if (!jwt.issuer || !jwt.audience) {
      fail(
        `${path}.issuer and ${path}.audience are required in production ` +
          `(or set ${path}.allowMissingIssuerAudience: true as a documented exception)`,
      );
    }
  }
  assertBoolean(jwt, 'allowMissingIssuerAudience', path);

  const refresh = jwt.refreshToken as JwtTokenConfig | undefined;
  if (refresh) {
    // Refresh tokens are always signed with HMAC-SHA256, whatever the access-token algorithm.
    assertStrongSecret(refresh.secret, `${path}.refreshToken.secret`);
    if (refresh.secret === accessSecret) {
      fail(`${path}.refreshToken.secret must differ from the access token secret`);
    }
    if (
      refresh.absoluteExpiresIn !== undefined &&
      typeof refresh.absoluteExpiresIn !== 'string' &&
      typeof refresh.absoluteExpiresIn !== 'number'
    ) {
      fail(`${path}.refreshToken.absoluteExpiresIn must be a string or a number`);
    }
  }
}

function claimName(name: string, taken: Set<string>, path: string): void {
  if (RESERVED_STRATEGY_NAMES.includes(name))
    fail(`${path}: "${name}" is a reserved strategy name`);
  if (taken.has(name)) fail(`${path}: strategy name "${name}" is already used`);
  taken.add(name);
}

function validateSocial(social: unknown): void {
  assertObject(social, 'authentication.social');
  assertKnownKeys(social, ['google', 'facebook', 'x'], 'authentication.social');
  for (const [name, provider] of Object.entries(social)) {
    const path = `authentication.social.${name}`;
    assertObject(provider, path);
    assertKnownKeys(
      provider,
      ['enabled', 'clientId', 'clientSecret', 'appId', 'appSecret', 'callbackURL', 'scope'],
      path,
    );
    if (typeof provider.enabled !== 'boolean') fail(`${path}.enabled must be a boolean`);
    for (const key of ['clientId', 'clientSecret', 'appId', 'appSecret'])
      assertString(provider, key, path);
    assertStringArray(provider, 'scope', path);
    if (!provider.enabled) continue;
    const id = provider.clientId ?? (name === 'facebook' ? provider.appId : undefined);
    const secret = provider.clientSecret ?? (name === 'facebook' ? provider.appSecret : undefined);
    if (!id)
      fail(`${path}.clientId${name === 'facebook' ? ' (or appId)' : ''} is required when enabled`);
    if (!secret)
      fail(
        `${path}.clientSecret${name === 'facebook' ? ' (or appSecret)' : ''} is required when enabled`,
      );
    assertCallbackUrl(provider.callbackURL, path);
  }
}

function validateAuthentication(auth: unknown): void {
  assertObject(auth, 'authentication');
  assertKnownKeys(
    auth,
    [
      'defaultStrategy',
      'globalGuard',
      'jwt',
      'social',
      'userResolver',
      'strategies',
      'stateCookie',
      'stateStore',
      'refreshTokenStore',
      'allowStatelessRefresh',
    ],
    'authentication',
  );
  assertString(auth, 'defaultStrategy', 'authentication');
  assertBoolean(auth, 'globalGuard', 'authentication');

  const taken = new Set<string>();
  if (auth.jwt !== undefined) validateJwt(auth.jwt);
  if (auth.social !== undefined) validateSocial(auth.social);

  if (auth.userResolver !== undefined) {
    const r = auth.userResolver as unknown;
    const ok =
      typeof r === 'function' ||
      (isPlainObject(r) === false && typeof r === 'object' && r !== null);
    if (
      !ok ||
      (typeof r === 'object' && typeof (r as { resolve?: unknown }).resolve !== 'function')
    ) {
      fail('authentication.userResolver must be a class or an object with a resolve() method');
    }
  }

  if (auth.strategies !== undefined) {
    if (!Array.isArray(auth.strategies)) fail('authentication.strategies must be an array');
    (auth.strategies as unknown[]).forEach((entry, i) => {
      const path = `authentication.strategies[${i}]`;
      assertObject(entry, path);
      assertKnownKeys(entry, ['name', 'strategy', 'factory'], path);
      assertString(entry, 'name', path, true);
      claimName(entry.name as string, taken, path);
      if ((entry.strategy === undefined) === (entry.factory === undefined)) {
        fail(`${path} must define exactly one of "strategy" or "factory"`);
      }
      if (entry.factory !== undefined) {
        if (typeof entry.factory !== 'function') fail(`${path}.factory must be a function`);
      } else if (
        typeof entry.strategy !== 'function' &&
        !isPlainObject(entry.strategy) &&
        typeof entry.strategy !== 'object'
      ) {
        fail(`${path}.strategy must be a Passport strategy class or instance`);
      }
    });
  }

  if (auth.stateCookie !== undefined) {
    assertObject(auth.stateCookie, 'authentication.stateCookie');
    assertKnownKeys(
      auth.stateCookie,
      ['secure', 'maxAgeSeconds', 'secret'],
      'authentication.stateCookie',
    );
    assertString(auth.stateCookie, 'secret', 'authentication.stateCookie');
    if (auth.stateCookie.secret !== undefined) {
      assertStrongSecret(auth.stateCookie.secret as string, 'authentication.stateCookie.secret');
    }
  }
  if (auth.stateStore !== undefined) {
    const path = 'authentication.stateStore';
    assertObject(auth.stateStore, path);
    assertKnownKeys(
      auth.stateStore,
      ['mode', 'backend', 'maxAgeSeconds', 'maxOutstandingPerBrowser', 'secure'],
      path,
    );
    if (auth.stateStore.mode !== 'cookie' && auth.stateStore.mode !== 'server') {
      fail(`${path}.mode must be "cookie" or "server"`);
    }
    if (auth.stateStore.mode === 'server') {
      const backend = auth.stateStore.backend as { put?: unknown; take?: unknown } | undefined;
      if (!backend || typeof backend.put !== 'function' || typeof backend.take !== 'function') {
        fail(`${path}.backend must implement put() and take() when mode is "server"`);
      }
    } else if (auth.stateStore.backend !== undefined) {
      fail(`${path}.backend is only valid when mode is "server"`);
    }
    for (const [key, min, max] of [
      ['maxAgeSeconds', 1, 900],
      ['maxOutstandingPerBrowser', 1, 100],
    ] as const) {
      const value = (auth.stateStore as Record<string, unknown>)[key] as number | undefined;
      if (value !== undefined && (!Number.isInteger(value) || value < min || value > max)) {
        fail(`${path}.${key} must be an integer between ${min} and ${max}`);
      }
    }
  }
  if (auth.refreshTokenStore !== undefined) {
    const store = auth.refreshTokenStore as unknown;
    const validInstance =
      typeof store === 'object' &&
      store !== null &&
      typeof (store as RefreshTokenStore).store === 'function' &&
      typeof (store as RefreshTokenStore).consume === 'function' &&
      typeof (store as RefreshTokenStore).revoke === 'function';
    if (typeof store !== 'function' && !validInstance) {
      fail(
        'authentication.refreshTokenStore must be a class or an object implementing store(), consume(), and revoke()',
      );
    }
  }

  assertBoolean(auth, 'allowStatelessRefresh', 'authentication');
  if (process.env.NODE_ENV === 'production') {
    const jwtCfg = auth.jwt as JwtConfig | undefined;
    if (jwtCfg?.refreshToken && !auth.refreshTokenStore && auth.allowStatelessRefresh !== true) {
      fail(
        'authentication.refreshTokenStore is required in production when jwt.refreshToken is ' +
          'configured: without it rotation is stateless and refresh tokens can be replayed until ' +
          'expiry (set authentication.allowStatelessRefresh: true to accept that explicitly)',
      );
    }
    const instance = auth.refreshTokenStore as RefreshTokenStore | undefined;
    if (instance && typeof instance === 'object' && typeof instance.revokeFamily !== 'function') {
      fail(
        'authentication.refreshTokenStore must implement revokeFamily() in production ' +
          '(needed to neutralise a stolen token family on reuse)',
      );
    }
  }

  const defaultStrategy = (auth.defaultStrategy as string | undefined) ?? 'jwt';
  const available = new Set<string>(['jwt', 'google', 'facebook', 'x']);
  for (const s of (auth.strategies as Array<{ name: string }>) ?? []) available.add(s.name);
  if (!available.has(defaultStrategy)) {
    fail(`authentication.defaultStrategy "${defaultStrategy}" does not match any strategy`);
  }
  if (defaultStrategy === 'jwt' && auth.jwt === undefined && auth.globalGuard === true) {
    fail('authentication.jwt is required when the default strategy is "jwt"');
  }
}

function validateAuthorization(authz: unknown): void {
  assertObject(authz, 'authorization');
  assertKnownKeys(
    authz,
    ['enabled', 'globalGuard', 'mode', 'defaultBehavior', 'abilityFactory', 'tenancy'],
    'authorization',
  );
  assertBoolean(authz, 'enabled', 'authorization');
  assertBoolean(authz, 'globalGuard', 'authorization');
  if (
    authz.mode !== undefined &&
    !Object.values(AuthorizationMode).includes(authz.mode as AuthorizationMode)
  ) {
    fail(`authorization.mode must be one of: ${Object.values(AuthorizationMode).join(', ')}`);
  }
  if (
    authz.defaultBehavior !== undefined &&
    !['deny', 'allow-authenticated'].includes(authz.defaultBehavior as string)
  ) {
    fail('authorization.defaultBehavior must be "deny" or "allow-authenticated"');
  }
  if (authz.abilityFactory !== undefined) {
    const f = authz.abilityFactory as unknown;
    const ok =
      typeof f === 'function' ||
      (typeof f === 'object' &&
        f !== null &&
        typeof (f as { createForUser?: unknown }).createForUser === 'function');
    if (!ok) fail('authorization.abilityFactory must be a class or an object with createForUser()');
  }
  if (authz.tenancy !== undefined) {
    const path = 'authorization.tenancy';
    assertObject(authz.tenancy, path);
    assertKnownKeys(
      authz.tenancy,
      ['enabled', 'resolver', 'userProperty', 'resourceProperty'],
      path,
    );
    if (typeof authz.tenancy.enabled !== 'boolean') fail(`${path}.enabled must be a boolean`);
    assertString(authz.tenancy, 'userProperty', path);
    assertString(authz.tenancy, 'resourceProperty', path);
  }
}

/**
 * Validate the module configuration and apply defaults.
 *
 * The returned object keeps the original values untouched (class references and instances such as
 * ability factories or user resolvers are preserved by identity).
 */
export function validateConfig(input: AuthModuleConfig): ValidatedAuthModuleConfig {
  if (input === undefined || input === null) fail('configuration is required');
  const config: AuthModuleConfig = input;
  assertObject(input, 'config');
  assertKnownKeys(input, ['authentication', 'authorization'], 'config');

  if (config.authentication !== undefined) validateAuthentication(config.authentication);
  if (config.authorization !== undefined) validateAuthorization(config.authorization);

  return {
    ...config,
    authentication: {
      ...config.authentication,
      defaultStrategy: config.authentication?.defaultStrategy ?? AuthStrategy.JWT,
      globalGuard: config.authentication?.globalGuard ?? false,
    },
    authorization: {
      ...config.authorization,
      enabled: config.authorization?.enabled ?? false,
      globalGuard: config.authorization?.globalGuard ?? false,
      mode: config.authorization?.mode ?? AuthorizationMode.CASL,
      defaultBehavior: config.authorization?.defaultBehavior ?? 'deny',
    },
  };
}
