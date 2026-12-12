import { SetMetadata } from '@nestjs/common';

export const AUTH_STRATEGY_KEY = 'authStrategy';

/**
 * @UseStrategy('google') / @UseStrategy('jwt', 'keycloak')
 * Selects which Passport strategy (or strategies, first success wins) the AuthGuard uses
 * for a route or controller. Defaults to `authentication.defaultStrategy`.
 */
export const UseStrategy = (...strategies: string[]) =>
  SetMetadata(AUTH_STRATEGY_KEY, strategies.length === 1 ? strategies[0] : strategies);
