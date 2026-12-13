import type { Type } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';

/**
 * A passport instance that accepts and ignores registrations.
 *
 * `@nestjs/passport`'s `PassportStrategy()` mixin registers every strategy it constructs on the
 * process-wide Passport singleton, so two Neiore modules in one process (several Nest applications,
 * test suites, micro-frontends of one server) would overwrite each other's strategies by name.
 * Neiore strategies register themselves here instead, and the `StrategyRegistrar` registers them on
 * the Passport instance that belongs to its own module.
 */
const DETACHED = { use: () => undefined };

/**
 * Drop-in replacement for `PassportStrategy(Strategy, name)` that does not touch the global
 * Passport instance. Use it for custom strategy classes registered through
 * `authentication.strategies` so they stay isolated per Neiore module.
 */
export function NeiorePassportStrategy<T extends Type<any>>(
  strategy: T,
  name?: string,
  callbackArity?: true | number,
): { new (...args: any[]): InstanceType<T> } {
  const Base = PassportStrategy(strategy, name, callbackArity) as unknown as Type<object>;
  class Detached extends Base {
    getPassportInstance(): unknown {
      return DETACHED;
    }
  }
  return Detached as unknown as { new (...args: any[]): InstanceType<T> };
}
