import {
  Inject,
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
  Type,
} from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import type { Authenticator } from 'passport';
import type { Strategy as PassportStrategyBase } from 'passport';
import { AUTH_MODULE_CONFIG, NEIORE_PASSPORT } from '../common/constants';
import { resolveInstance } from '../common/utils/di.util';
import { ValidatedAuthModuleConfig } from '../config/configuration';
import { UserResolver } from './authentication.types';
import { JwtStrategy } from './strategies/jwt/jwt.strategy';

/**
 * Registers every configured Passport strategy at application start.
 *
 * It runs from the resolved configuration, so it behaves identically for forRoot and forRootAsync
 * and fails fast (application bootstrap error) when a strategy cannot be created.
 *
 * Community ships only the JWT strategy
 * adapters are provided by the commercial editions through `authentication.strategies` factories.
 */
@Injectable()
export class StrategyRegistrar implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(StrategyRegistrar.name);
  private readonly names: string[] = [];

  constructor(
    @Inject(AUTH_MODULE_CONFIG)
    private readonly config: ValidatedAuthModuleConfig,
    private readonly moduleRef: ModuleRef,
    @Inject(NEIORE_PASSPORT) private readonly passport: Authenticator,
  ) {}

  /** Names of the strategies registered with Passport. */
  get registered(): readonly string[] {
    return this.names;
  }

  async onModuleInit(): Promise<void> {
    const auth = this.config.authentication;
    const userResolver = auth.userResolver
      ? await resolveInstance<UserResolver>(this.moduleRef, auth.userResolver)
      : undefined;

    if (auth.jwt) {
      this.use('jwt', new JwtStrategy(auth.jwt, userResolver));
    }

    for (const custom of auth.strategies ?? []) {
      let instance: unknown;
      if (custom.factory) {
        // Extension seam: factories (used by provider packages such as the commercial editions)
        // receive the shared user resolver, so they reuse the common identity path.
        instance = await custom.factory({ userResolver });
      } else if (typeof custom.strategy === 'function') {
        instance = await this.moduleRef.create(custom.strategy as Type<unknown>);
      } else {
        instance = custom.strategy;
      }
      this.use(custom.name, instance as PassportStrategyBase);
    }

    this.logger.log(`Registered authentication strategies: ${this.names.join(', ') || '(none)'}`);
  }

  /** Remove this module's strategies so a stopped application leaves nothing behind. */
  onApplicationShutdown(): void {
    for (const name of this.names.splice(0)) this.passport.unuse(name);
  }

  private use(name: string, strategy: PassportStrategyBase): void {
    if (this.names.includes(name)) {
      throw new Error(`Authentication strategy "${name}" is registered twice in this module`);
    }
    this.passport.use(name, strategy);
    this.names.push(name);
  }
}
