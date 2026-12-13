/**
 * @neiore/core/extension
 *
 * Supported extension surface for provider packages (for example the commercial Professional and
 * Enterprise editions). It exposes the building blocks of the Community authentication path so an
 * extension reuses the single authoritative implementation instead of duplicating it:
 *
 *  - register strategies through `authentication.strategies` with a `factory`;
 *  - build the normalized identity and run the application's `UserResolver`.
 *
 * Everything here follows semver together with the main entry point.
 */
export { NeiorePassportStrategy } from './authentication/strategies/common/passport-strategy';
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
