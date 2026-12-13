import {
  CanActivate,
  ExecutionContext,
  HttpException,
  Inject,
  Injectable,
  Logger,
  Optional,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Authenticator } from 'passport';
import { IS_PUBLIC_KEY } from '../../common/decorators/public.decorator';
import { AUTH_STRATEGY_KEY } from '../../common/decorators/use-strategy.decorator';
import { AUTH_MODULE_CONFIG, NEIORE_PASSPORT } from '../../common/constants';
import { ValidatedAuthModuleConfig } from '../../config/configuration';

/**
 * AuthGuard - authentication guard built on Passport.
 *
 * - Skips routes marked with @Public() (unless they also select a strategy with @UseStrategy()).
 * - Uses the strategy chosen with @UseStrategy(...), or `authentication.defaultStrategy`.
 * - Responds 401 for any authentication failure; misconfiguration is logged server-side.
 * - Authenticates through the Passport instance of its own Neiore module, never the global singleton.
 *
 * Usage:
 *   @UseGuards(AuthGuard)
 *   @UseStrategy('custom') @UseGuards(AuthGuard)
 */
@Injectable()
export class AuthGuard implements CanActivate {
  private readonly logger = new Logger(AuthGuard.name);

  constructor(
    protected readonly reflector: Reflector,
    @Optional() @Inject(AUTH_MODULE_CONFIG) protected readonly config?: ValidatedAuthModuleConfig,
    @Optional() @Inject(NEIORE_PASSPORT) protected readonly passport?: Authenticator,
  ) {}

  protected get defaultStrategy(): string {
    return this.config?.authentication?.defaultStrategy || 'jwt';
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];

    const selected = this.reflector.getAllAndOverride<string | string[]>(
      AUTH_STRATEGY_KEY,
      targets,
    );

    // @Public() skips authentication, unless a strategy was chosen explicitly with @UseStrategy():
    // that combination is a login endpoint (e.g. the start/callback of an OAuth flow), which is
    // exempt from the global guard but must still run its strategy.
    if (
      this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets) &&
      selected === undefined
    ) {
      return true;
    }

    const strategies = selected ?? this.defaultStrategy;
    const key = Array.isArray(strategies) ? strategies.join(',') : strategies;

    if (!this.passport) {
      this.logger.error('AuthGuard used outside an Neiore module: no Passport instance available');
      throw new UnauthorizedException('Authentication failed');
    }
    const passport = this.passport;
    const http = context.switchToHttp();
    const request = http.getRequest();
    const response = http.getResponse();

    try {
      // Same contract as the @nestjs/passport guard: session-less, user attached as `request.user`.
      // Redirect-style results (OAuth start) answer the response directly and never call back.
      const user = await new Promise<unknown>((resolve, reject) => {
        passport.authenticate(
          strategies,
          { session: false },
          (err: unknown, authenticated: unknown, info: unknown) => {
            request.authInfo = info;
            if (err || !authenticated) return reject(err || new UnauthorizedException());
            resolve(authenticated);
          },
        )(request, response, (err?: unknown) => (err ? reject(err) : resolve(undefined)));
      });
      if (user !== undefined) request.user = user;
      return true;
    } catch (error) {
      if (error instanceof HttpException) {
        throw error;
      }
      this.logger.error(`Authentication error for strategy "${key}": ${(error as Error)?.message}`);
      throw new UnauthorizedException('Authentication failed');
    }
  }
}

/**
 * Registered as APP_GUARD by AuthModule. Active only when `authentication.globalGuard` is true,
 * which is evaluated at runtime so it also works with forRootAsync.
 */
@Injectable()
export class GlobalAuthGuard extends AuthGuard {
  override async canActivate(context: ExecutionContext): Promise<boolean> {
    if (!this.config?.authentication?.globalGuard) {
      return true;
    }
    // Public routes are never blocked by the global guard; routes that also use
    // `@UseGuards(AuthGuard)` + `@UseStrategy()` run their strategy through that explicit guard.
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) {
      return true;
    }
    return super.canActivate(context);
  }
}
