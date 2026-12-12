/**
 * @neiore/core/extension
 *
 * Supported extension surface for provider packages (for example the commercial Professional and
 * Enterprise editions). It exposes the building blocks of the Community authentication path so an
 * extension reuses the single authoritative implementation instead of duplicating it:
 *
 *  - register strategies through `authentication.strategies` with a `factory`;
 *  - sign OAuth state / PKCE / strategy context into cookies with `CookieStateStore`;
 *  - build the normalized identity and run the application's `UserResolver`.
 *
 * Everything here follows semver together with the main entry point.
 */
export {
  CookieStateStore,
  CookieStateOptions,
  STATE_CONTEXT,
} from './authentication/state/cookie-state-store';
export {
  ServerStateStore,
  ServerStateOptions,
  OAuthStateBackend,
  InMemoryStateBackend,
  RedisStateBackend,
  RedisLikeClient,
} from './authentication/state/server-state-store';
export {
  StateStoreFactory,
  StateStoreConfig,
  StateStoreSource,
  PassportStateStore,
  resolveStateStore,
} from './authentication/state/state-store.factory';
export { AuthXPassportStrategy } from './authentication/strategies/common/passport-strategy';
export {
  buildOAuthIdentity,
  finalizeIdentity,
  fetchJsonProfile,
  getProviderCredentials,
} from './authentication/strategies/common/identity';
export { asStrategyOptions } from './authentication/strategies/common/strategy-options';
export { claimList } from './common/utils/claims.util';
export {
  CustomStrategyRegistration,
  StrategyFactoryContext,
  PassportStrategyLike,
  UserResolver,
} from './authentication/authentication.types';
export { AuthenticatedUser, OAuthProfile } from './common/types/auth.types';
