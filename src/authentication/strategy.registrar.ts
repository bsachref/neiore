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
import { AUTH_MODULE_CONFIG, AUTHX_PASSPORT } from '../common/constants';
import { resolveInstance } from '../common/utils/di.util';
import { ValidatedAuthModuleConfig } from '../config/configuration';
import { UserResolver } from './authentication.types';
import { JwtStrategy } from './strategies/jwt/jwt.strategy';
import { GoogleStrategy } from './strategies/google/google.strategy';
import { FacebookStrategy } from './strategies/facebook/facebook.strategy';
import { XStrategy } from './strategies/x/x.strategy';
import { InMemoryStateBackend } from './state/server-state-store';
import { createStateStoreFactory } from './state/state-store.factory';

/**
 * Registers every configured Passport strategy at application start.
 *
 * It runs from the resolved configuration, so it behaves identically for forRoot and forRootAsync
 * and fails fast (application bootstrap error) when a strategy cannot be created.
 */
@Injectable()
export class StrategyRegistrar implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(StrategyRegistrar.name);
  private readonly names: string[] = [];

  constructor(
    @Inject(AUTH_MODULE_CONFIG)
    private readonly config: ValidatedAuthModuleConfig,
    private readonly moduleRef: ModuleRef,
    @Inject(AUTHX_PASSPORT) private readonly passport: Authenticator,
  ) {}

  /** Names of the strategies registered with Passport. */
  get registered(): readonly string[] {
    return this.names;
  }

  async onModuleInit(): Promise<void> {
    const auth = this.config.authentication;
    const cookie = createStateStoreFactory(auth.stateCookie, auth.stateStore);
    if (
      auth.stateStore?.mode === 'server' &&
      auth.stateStore.backend instanceof InMemoryStateBackend &&
      process.env.NODE_ENV === 'production'
    ) {
      this.logger.warn(
        'authentication.stateStore uses the in-memory backend in production: OAuth callbacks only ' +
          'succeed on the instance that started the login. Use RedisStateBackend (or your own) ' +
          'when running several instances.',
      );
    }
    const userResolver = auth.userResolver
      ? await resolveInstance<UserResolver>(this.moduleRef, auth.userResolver)
      : undefined;

    if (auth.jwt) {
      this.use('jwt', new JwtStrategy(auth.jwt, userResolver));
    }

    const social = auth.social;
    if (social?.google?.enabled)
      this.use('google', new GoogleStrategy(social.google, userResolver, cookie));
    if (social?.facebook?.enabled)
      this.use('facebook', new FacebookStrategy(social.facebook, userResolver, cookie));
    if (social?.x?.enabled) this.use('x', new XStrategy(social.x, userResolver, cookie));

    for (const custom of auth.strategies ?? []) {
      let instance: unknown;
      if (custom.factory) {
        // Extension seam: factories (used by commercial provider packages) receive the shared
        // user resolver and state-cookie options, so they reuse the common identity path.
        instance = await custom.factory({
          userResolver,
          cookie: auth.stateCookie,
          createStateStore: cookie,
        });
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
