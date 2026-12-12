import {
  DynamicModule,
  InjectionToken,
  Module,
  ModuleMetadata,
  OptionalFactoryDependency,
  Provider,
} from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { AUTH_MODULE_CONFIG } from '../common/constants';
import { AuthModuleConfig, validateConfig } from '../config/configuration';
import { AuthService } from './auth.service';
import { AuthenticationModule } from '../authentication/authentication.module';
import { AuthorizationModule } from '../authorization/authorization.module';
import { GlobalAuthGuard } from '../authentication/guards/auth.guard';
import { GlobalAuthorizationGuard } from '../authorization/guards/authorization.guard';

/**
 * AuthModule options
 */
export interface AuthModuleOptions {
  /** Make the module (and its exports) available everywhere. Default true. */
  isGlobal?: boolean;
}

export interface AuthModuleAsyncOptions extends AuthModuleOptions {
  imports?: ModuleMetadata['imports'];
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
  // `never[]` (not `unknown[]`) so that typed factories such as `(config: ConfigService) => ...` are assignable.
  useFactory: (...args: never[]) => Promise<AuthModuleConfig> | AuthModuleConfig;
}

const sharedProviders: Provider[] = [
  AuthService,
  // Both guards are always registered and decide at runtime from the configuration, which is what
  // makes `globalGuard` work with forRootAsync. Authentication is listed first so it runs first.
  { provide: APP_GUARD, useClass: GlobalAuthGuard },
  { provide: APP_GUARD, useClass: GlobalAuthorizationGuard },
];

const sharedExports = [AUTH_MODULE_CONFIG, AuthService, AuthenticationModule, AuthorizationModule];

/**
 * AuthModule - single entry point for authentication and authorization.
 *
 * AuthModule.forRoot({...}) or AuthModule.forRootAsync({ useFactory, inject })
 */
@Module({})
export class AuthModule {
  static forRoot(config: AuthModuleConfig, options: AuthModuleOptions = {}): DynamicModule {
    const validated = validateConfig(config);

    return {
      module: AuthModule,
      global: options.isGlobal ?? true,
      imports: [AuthenticationModule, AuthorizationModule],
      providers: [{ provide: AUTH_MODULE_CONFIG, useValue: validated }, ...sharedProviders],
      exports: sharedExports,
    };
  }

  static forRootAsync(options: AuthModuleAsyncOptions): DynamicModule {
    return {
      module: AuthModule,
      global: options.isGlobal ?? true,
      imports: [...(options.imports ?? []), AuthenticationModule, AuthorizationModule],
      providers: [
        {
          provide: AUTH_MODULE_CONFIG,
          useFactory: async (...args: unknown[]) =>
            validateConfig(await options.useFactory(...(args as never[]))),
          inject: options.inject ?? [],
        },
        ...sharedProviders,
      ],
      exports: sharedExports,
    };
  }
}
