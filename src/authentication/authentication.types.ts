import { Type } from '@nestjs/common';
import { AuthenticatedUser } from '../common/types/auth.types';
import type { CookieStateOptions } from './state/cookie-state-store';
import type { StateStoreFactory } from './state/state-store.factory';

/**
 * User resolver interface.
 *
 * Applications implement this to turn the normalized identity produced by a strategy
 * (`{ id, email, name, provider, profile, ... }` or the verified JWT claims) into their own user
 * (typically by loading or creating it in the database). Returning `null` rejects the login.
 */
export interface UserResolver<TIdentity = AuthenticatedUser, TUser = AuthenticatedUser> {
  resolve(identity: TIdentity): Promise<TUser | null | undefined> | TUser | null | undefined;
}

/** Minimal shape of a Passport strategy instance. */
export type PassportStrategyLike = {
  authenticate: (...args: never[]) => unknown;
};

/** What the module hands to a strategy factory so providers reuse the shared identity path. */
export interface StrategyFactoryContext {
  /** The configured UserResolver (already resolved through DI), if any. */
  userResolver?: UserResolver;
  /** The configured OAuth state-cookie options (legacy; prefer `createStateStore`). */
  cookie?: CookieStateOptions;
  /**
   * Builds the state store selected by `authentication.stateStore` (cookie or server-side) for one
   * provider. Providers should use this so they follow the application's replay-protection choice.
   */
  createStateStore?: StateStoreFactory;
}

/**
 * Custom strategy registration. Provide exactly one of:
 *  - `strategy`: a Passport strategy instance, or a class (instantiated with DI);
 *  - `factory`: builds the strategy from the shared module context. This is the extension seam used
 *    by provider packages (for example generic OAuth2/OIDC in the commercial editions).
 */
export type CustomStrategyRegistration =
  | {
      name: string;
      strategy: Type<unknown> | PassportStrategyLike;
      factory?: undefined;
    }
  | {
      name: string;
      factory: (
        context: StrategyFactoryContext,
      ) => PassportStrategyLike | Promise<PassportStrategyLike>;
      strategy?: undefined;
    };

/**
 * Strategy metadata
 */
export interface StrategyMetadata {
  name: string;
  enabled: boolean;
}
