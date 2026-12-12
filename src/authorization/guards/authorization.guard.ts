import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../../common/decorators/public.decorator';
import { AUTH_MODULE_CONFIG } from '../../common/constants';
import { ValidatedAuthModuleConfig } from '../../config/configuration';
import {
  AuthorizationContext,
  AuthorizationOptions,
  AuthRequest,
  AuthenticatedUser,
} from '../../common/types/auth.types';
import { claimList } from '../../common/utils/claims.util';
import { AuthorizationService } from '../authorization.service';
import { PolicyRef } from '../authorization.types';
import {
  AUTHORIZE_KEY,
  CHECK_ABILITY_KEY,
  AbilityRequirement,
  ROLES_KEY,
  PERMISSIONS_KEY,
  POLICY_KEY,
  RESOURCE_KEY,
  ResourceOptions,
  ALLOW_AUTHENTICATED_KEY,
} from '../decorators';

/**
 * AuthorizationGuard - evaluates roles, permissions, @Authorize rules, CASL abilities and policies.
 *
 * It fails closed: a route that declares no authorization metadata is denied unless it uses
 * @AllowAuthenticated(), @Public(), or `authorization.defaultBehavior` is `allow-authenticated`.
 * It must run after the authentication guard (the user is read from the request).
 */
@Injectable()
export class AuthorizationGuard implements CanActivate {
  constructor(
    protected readonly reflector: Reflector,
    protected readonly authorizationService: AuthorizationService,
    @Inject(AUTH_MODULE_CONFIG) protected readonly config: ValidatedAuthModuleConfig,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    const meta = <T>(key: string) => this.reflector.getAllAndOverride<T>(key, targets);

    if (meta<boolean>(IS_PUBLIC_KEY)) return true;
    if (!this.config.authorization.enabled) return true;

    const request = context.switchToHttp().getRequest();
    const user = request.user;
    if (!user) throw new UnauthorizedException('Authentication required');

    const tenant = await this.checkTenant(request, user);

    const roles = meta<string[]>(ROLES_KEY) ?? [];
    const permissions = meta<string[]>(PERMISSIONS_KEY) ?? [];
    const authorize = meta<AuthorizationOptions>(AUTHORIZE_KEY);
    const abilities = meta<AbilityRequirement[]>(CHECK_ABILITY_KEY) ?? [];
    const policies = meta<PolicyRef[]>(POLICY_KEY) ?? [];

    const hasRules =
      roles.length > 0 ||
      permissions.length > 0 ||
      !!authorize ||
      abilities.length > 0 ||
      policies.length > 0;
    if (!hasRules) {
      if (
        meta<boolean>(ALLOW_AUTHENTICATED_KEY) ||
        this.config.authorization.defaultBehavior === 'allow-authenticated'
      ) {
        return true;
      }
      throw new ForbiddenException('Access denied');
    }

    if (roles.length > 0 && !roles.some((role) => claimList(user.roles).includes(role))) {
      throw new ForbiddenException('Insufficient role permissions');
    }
    if (
      permissions.length > 0 &&
      !permissions.every((p) => claimList(user.permissions).includes(p))
    ) {
      throw new ForbiddenException('Insufficient permissions');
    }

    const needsResource = !!authorize || abilities.length > 0 || policies.length > 0;
    const resource = needsResource
      ? await this.authorizationService.resolveResource(
          meta<ResourceOptions>(RESOURCE_KEY),
          context,
          { tenant, user },
        )
      : null;

    const authContext: AuthorizationContext = { user, request, resource, tenant };

    if (
      authorize &&
      !(await this.authorizationService.evaluateRules(user, authorize, authContext))
    ) {
      throw new ForbiddenException('Authorization denied');
    }

    for (const { action, subject } of abilities) {
      const allowed = await this.authorizationService.can(
        user,
        action,
        this.authorizationService.toSubject(subject, resource),
        { request, tenant },
      );
      if (!allowed) throw new ForbiddenException('Insufficient permissions for this action');
    }

    for (const policy of policies) {
      if (!(await this.authorizationService.evaluatePolicy(policy, authContext))) {
        throw new ForbiddenException('Policy check failed');
      }
    }

    return true;
  }

  /**
   * The tenant is the one the authenticated user belongs to. A resolver (header, subdomain, path)
   * only states which tenant the request addresses and must agree with it; without a resolver the
   * user's own tenant is used. Nothing in the request body, query or headers can widen access.
   */
  private async checkTenant(
    request: AuthRequest,
    user: AuthenticatedUser,
  ): Promise<string | undefined> {
    const tenancy = this.config.authorization.tenancy;
    if (!tenancy?.enabled) return undefined;

    const raw = user[tenancy.userProperty ?? 'tenantId'];
    const userTenant = raw === undefined || raw === null || raw === '' ? undefined : String(raw);
    if (userTenant === undefined) throw new ForbiddenException('Tenant mismatch');

    if (tenancy.resolver === undefined) return userTenant;

    const requested = await this.authorizationService.resolveTenant(request);
    if (!requested) throw new ForbiddenException('Tenant could not be resolved');
    if (requested !== userTenant) throw new ForbiddenException('Tenant mismatch');
    return userTenant;
  }
}

/**
 * Registered as APP_GUARD by AuthModule. Active only when `authorization.enabled` and
 * `authorization.globalGuard` are true (evaluated at runtime, so it works with forRootAsync).
 */
@Injectable()
export class GlobalAuthorizationGuard extends AuthorizationGuard {
  override async canActivate(context: ExecutionContext): Promise<boolean> {
    const { enabled, globalGuard } = this.config.authorization;
    if (!enabled || !globalGuard) return true;
    return super.canActivate(context);
  }
}
