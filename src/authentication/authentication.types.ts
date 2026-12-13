import { Type } from '@nestjs/common';
import { AuthenticatedUser } from '../common/types/auth.types';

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
}

/**
 * Custom strategy registration. Provide exactly one of:
 *  - `strategy`: a Passport strategy instance, or a class (instantiated with DI);
 *  - `factory`: builds the strategy from the shared module context. This is the extension seam used
 *    by provider packages (for example the commercial Professional and Enterprise editions).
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
