/**
 * @neiore/core
 * AuthX Community: NestJS authentication & authorization built on Passport and CASL
 */

// Modules & services
export { AuthModule, AuthModuleOptions, AuthModuleAsyncOptions } from './auth/auth.module';
export { AuthService, TokenPair } from './auth/auth.service';
export { AuthorizationService } from './authorization/authorization.service';

// Configuration
export {
  AuthModuleConfig,
  AuthenticationConfig,
  AuthorizationConfig,
  TenancyConfig,
  JwtConfig,
  JwtTokenConfig,
  JwtAlgorithm,
  SocialProviderConfig,
  validateConfig,
} from './config/configuration';

// OAuth state stores (replay protection for social / OAuth2 / OIDC logins)
export {
  OAuthStateBackend,
  InMemoryStateBackend,
  RedisStateBackend,
  RedisLikeClient,
} from './authentication/state/server-state-store';
export { StateStoreConfig } from './authentication/state/state-store.factory';
export { AuthXPassportStrategy } from './authentication/strategies/common/passport-strategy';

// Constants (DI tokens)
export { AUTH_MODULE_CONFIG } from './common/constants';

// Types
export {
  AuthenticatedUser,
  AuthRequest,
  JwtPayload,
  RefreshTokenStore,
  AuthStrategy,
  AuthorizationMode,
  DefaultBehavior,
  AuthenticationContext,
  AuthorizationContext,
  AuthorizationCondition,
  AuthorizationRule,
  AuthorizationOptions,
  OAuthProfile,
} from './common/types/auth.types';
export {
  UserResolver,
  CustomStrategyRegistration,
  StrategyFactoryContext,
  PassportStrategyLike,
  StrategyMetadata,
} from './authentication/authentication.types';
export {
  AbilityFactory,
  AbilityContext,
  AuthorizationPolicy,
  PolicyRef,
  ResourceResolver,
  ResourceLoader,
  ResourceLoadContext,
  TenantResolver,
} from './authorization/authorization.types';
export { ResourceOptions } from './authorization/decorators/resource';
export { AbilityRequirement } from './authorization/decorators/check-ability';

// Guards
export { generateSecret } from './common/utils/secret.util';
export { getProviderCredentials } from './authentication/strategies/common/identity';
export { AuthGuard } from './authentication/guards/auth.guard';
export { AuthorizationGuard } from './authorization/guards/authorization.guard';

// Decorators
export { Public } from './common/decorators/public.decorator';
export { CurrentUser } from './common/decorators/current-user.decorator';
export { UseStrategy } from './common/decorators/use-strategy.decorator';
export { Authorize } from './authorization/decorators/authorize';
export { CheckAbility } from './authorization/decorators/check-ability';
export { Roles } from './authorization/decorators/roles';
export { Permissions } from './authorization/decorators/permissions';
export { Policy } from './authorization/decorators/policy';
export { Resource } from './authorization/decorators/resource';
export { AllowAuthenticated } from './authorization/decorators/allow-authenticated';

// Errors
export {
  AuthenticationRequiredException,
  AuthenticationFailedException,
  InvalidTokenException,
  AuthorizationDeniedException,
  InsufficientPermissionsException,
} from './common/errors/auth.errors';

export {
  RedisRefreshTokenStore,
  RedisEvalClient,
  RedisRefreshTokenStoreOptions,
} from './auth/refresh-stores/redis-refresh-token-store';
export {
  PostgresRefreshTokenStore,
  PostgresRefreshTokenStoreOptions,
  PgQueryable,
  refreshTokenTableSql,
  refreshTokenBackfillSql,
  refreshTokenDropFamilySql,
} from './auth/refresh-stores/postgres-refresh-token-store';
