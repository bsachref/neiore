import {
  ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  Logger,
  NotFoundException,
  OnModuleInit,
  Type,
} from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import { AnyAbility, createMongoAbility, subject as caslSubject } from '@casl/ability';
import { AUTH_MODULE_CONFIG } from '../common/constants';
import { ValidatedAuthModuleConfig } from '../config/configuration';
import {
  AuthorizationContext,
  AuthorizationMode,
  AuthorizationOptions,
  AuthorizationRule,
  AuthRequest,
  ClassType,
} from '../common/types/auth.types';
import { claimList } from '../common/utils/claims.util';
import { getPath, looseEquals } from '../common/utils/object.util';
import { resolveInstance } from '../common/utils/di.util';
import {
  AbilityContext,
  AbilityFactory,
  AuthorizationPolicy,
  PolicyRef,
  ResourceLoader,
  ResourceLoadContext,
  ResourceResolver,
  TenantResolver,
} from './authorization.types';
import { ResourceOptions } from './decorators/resource';
import { InsufficientPermissionsException } from '../common/errors/auth.errors';

type SubjectType = string | ClassType;

/**
 * AuthorizationService - centralized authorization logic (roles, permissions, CASL, policies,
 * conditions, tenancy). Everything fails closed: incomplete rules and missing data deny access.
 */
@Injectable()
export class AuthorizationService implements OnModuleInit {
  private readonly logger = new Logger(AuthorizationService.name);
  private abilityFactory?: AbilityFactory;
  private tenantResolver?: TenantResolver;
  private readonly instances = new Map<unknown, unknown>();
  // request -> tenant -> user object -> ability. The user is part of the key so an ability built
  // for one user is never returned for another user within the same request.
  private readonly abilityCache = new WeakMap<
    object,
    Map<string, WeakMap<object, Promise<AnyAbility>>>
  >();

  constructor(
    @Inject(AUTH_MODULE_CONFIG) private readonly config: ValidatedAuthModuleConfig,
    private readonly moduleRef: ModuleRef,
  ) {}

  async onModuleInit(): Promise<void> {
    const authz = this.config.authorization;
    if (authz.abilityFactory) {
      this.abilityFactory = await resolveInstance<AbilityFactory>(
        this.moduleRef,
        authz.abilityFactory,
      );
    } else if (authz.enabled && authz.mode === AuthorizationMode.CASL) {
      this.logger.warn(
        'No abilityFactory configured: CASL checks (action/subject, @CheckAbility) will always deny.',
      );
    }

    const resolver = authz.tenancy?.enabled ? authz.tenancy.resolver : undefined;
    if (resolver) {
      this.tenantResolver =
        typeof resolver === 'function' && !this.isClass(resolver)
          ? { resolve: resolver as TenantResolver['resolve'] }
          : await resolveInstance<TenantResolver>(this.moduleRef, resolver as Type<TenantResolver>);
    }
  }

  /**
   * Build the CASL ability of a user. When a request is given the ability is cached for the
   * duration of that request.
   */
  async createAbility(user: unknown, context: AbilityContext = {}): Promise<AnyAbility> {
    const { request } = context;
    const tenantKey = context.tenant ?? '';
    if (request && typeof request === 'object' && user !== null && typeof user === 'object') {
      let perTenant = this.abilityCache.get(request);
      if (!perTenant) this.abilityCache.set(request, (perTenant = new Map()));
      let perUser = perTenant.get(tenantKey);
      if (!perUser) perTenant.set(tenantKey, (perUser = new WeakMap()));
      let pending = perUser.get(user);
      if (!pending) perUser.set(user, (pending = this.buildAbility(user, context)));
      return pending;
    }
    return this.buildAbility(user, context);
  }

  private async buildAbility(user: unknown, context: AbilityContext): Promise<AnyAbility> {
    if (this.config.authorization.mode === AuthorizationMode.CASL && this.abilityFactory) {
      return this.abilityFactory.createForUser(user, context);
    }
    // Default ability: deny everything.
    return createMongoAbility([]);
  }

  /** Check whether the user can perform `action` on `subject` (a type name, class, or entity). */
  async can(
    user: unknown,
    action: string,
    subject: unknown,
    context: AbilityContext = {},
  ): Promise<boolean> {
    const ability = await this.createAbility(user, context);
    return ability.can(action, subject);
  }

  /** Throws a 403 when the user cannot perform the action. */
  async assertCan(
    user: unknown,
    action: string,
    subject: unknown,
    context: AbilityContext = {},
  ): Promise<void> {
    if (!(await this.can(user, action, subject, context))) {
      throw new InsufficientPermissionsException();
    }
  }

  /**
   * Evaluate the options of @Authorize(). Own criteria, `anyOf` and `allOf` are combined with AND.
   * Options without any criterion deny.
   */
  async evaluateRules(
    user: unknown,
    options: AuthorizationOptions,
    context: AuthorizationContext,
  ): Promise<boolean> {
    const { anyOf, allOf, ...own } = options;
    let evaluated = false;

    if (Object.keys(own).length > 0) {
      evaluated = true;
      if (!(await this.evaluateRule(user, own, context))) return false;
    }
    if (anyOf !== undefined) {
      evaluated = true;
      let any = false;
      for (const rule of anyOf) {
        if (await this.evaluateRule(user, rule, context)) {
          any = true;
          break;
        }
      }
      if (!any) return false;
    }
    if (allOf !== undefined) {
      evaluated = true;
      if (allOf.length === 0) return false;
      for (const rule of allOf) {
        if (!(await this.evaluateRule(user, rule, context))) return false;
      }
    }
    return evaluated;
  }

  /** Evaluate a single rule: every criterion present must pass; a rule without criteria denies. */
  async evaluateRule(
    user: unknown,
    rule: AuthorizationRule,
    context: AuthorizationContext,
  ): Promise<boolean> {
    const criteria = ['role', 'permission', 'action', 'subject', 'condition'].filter(
      (key) => (rule as Record<string, unknown>)[key] !== undefined,
    );
    if (criteria.length === 0) return false;

    const u = (user ?? {}) as { roles?: unknown; permissions?: unknown };

    if (rule.role !== undefined && !claimList(u.roles).includes(rule.role)) return false;
    if (rule.permission !== undefined && !claimList(u.permissions).includes(rule.permission))
      return false;

    if (rule.action !== undefined || rule.subject !== undefined) {
      if (rule.action === undefined || rule.subject === undefined) return false; // incomplete rule
      const ability = await this.createAbility(user, {
        request: context.request,
        tenant: context.tenant,
      });
      if (!ability.can(rule.action, this.toSubject(rule.subject, context.resource))) return false;
    }

    if (rule.condition !== undefined) {
      const resource = context.resource;
      if (resource === null || typeof resource !== 'object') return false; // nothing to compare against
      for (const [key, expected] of Object.entries(rule.condition)) {
        const value =
          typeof expected === 'string' && expected.startsWith('$user.')
            ? getPath(user, expected.slice('$user.'.length))
            : expected;
        if (!looseEquals(getPath(resource, key), value)) return false;
      }
    }

    return true;
  }

  /** Evaluate a policy class or instance. */
  async evaluatePolicy(policy: PolicyRef, context: AuthorizationContext): Promise<boolean> {
    const instance = await this.instanceOf<AuthorizationPolicy>(policy);
    if (typeof instance?.evaluate !== 'function') {
      throw new Error('A policy must implement evaluate(context)');
    }
    return (await instance.evaluate(context)) === true;
  }

  /** Resolve the current tenant (undefined when tenancy is disabled or nothing is found). */
  async resolveTenant(request: AuthRequest): Promise<string | undefined> {
    if (!this.tenantResolver) return undefined;
    const tenant = await this.tenantResolver.resolve(request);
    return tenant === undefined || tenant === null || tenant === '' ? undefined : String(tenant);
  }

  /**
   * Obtain the resource described by @Resource().
   *
   * Fails closed: a request-supplied value without a trusted loader is rejected (unless explicitly
   * allowed), loaders and resolvers receive the trusted tenant, and with tenancy enabled an entity
   * must belong to the current tenant. A foreign tenant's entity is reported as "not found" so its
   * existence is not revealed.
   */
  async resolveResource(
    options: ResourceOptions | undefined,
    context: ExecutionContext,
    trusted: ResourceLoadContext,
  ): Promise<unknown> {
    if (!options) return null;

    if ('resolver' in options) {
      const resolver = await this.instanceOf<ResourceResolver>(options.resolver);
      const entity = (await resolver.resolve(context, trusted)) ?? null;
      return this.enforceTenant(entity, options, trusted.tenant);
    }

    const request = context.switchToHttp().getRequest();
    const source = request[options.source];
    const value = options.property ? source?.[options.property] : source;
    if (value === undefined || value === null) return null;

    if (options.loader) {
      const loader = await this.instanceOf<ResourceLoader>(options.loader);
      const entity = await loader.load(value, context, trusted);
      if (entity === null || entity === undefined)
        throw new NotFoundException('Resource not found');
      return this.enforceTenant(entity, options, trusted.tenant);
    }
    if (options.allowUntrustedInput !== true) {
      this.logger.error(
        `@Resource({ source: '${options.source}' }) on ${context.getClass().name}.${context.getHandler().name} has no loader: ` +
          'request input is not a trusted resource, so access is denied. Add a loader or resolver ' +
          '(or set allowUntrustedInput: true if the rule validates the input itself).',
      );
      throw new ForbiddenException('Access denied');
    }
    return options.property ? { [options.property]: value } : value;
  }

  private enforceTenant(
    entity: unknown,
    options: { tenantScoped?: boolean; tenantProperty?: string },
    tenant: string | undefined,
  ): unknown {
    const tenancy = this.config.authorization.tenancy;
    if (!tenancy?.enabled || options.tenantScoped === false) return entity;
    if (entity === null || typeof entity !== 'object') return entity;

    const property =
      options.tenantProperty ?? tenancy.resourceProperty ?? tenancy.userProperty ?? 'tenantId';
    const owner = getPath(entity, property);
    if (owner === undefined || owner === null || owner === '' || !tenant) {
      this.logger.error(
        `Resource has no "${property}" tenant owner while tenancy is enabled: access is denied. ` +
          'Expose the owning tenant on the entity or set tenantScoped: false for shared resources.',
      );
      throw new ForbiddenException('Access denied');
    }
    if (String(owner) !== tenant) throw new NotFoundException('Resource not found');
    return entity;
  }

  /** Build the CASL subject for a rule: the tagged resource when available, otherwise the type. */
  toSubject(type: SubjectType, resource: unknown): unknown {
    if (resource === null || typeof resource !== 'object') return type;
    if (typeof type === 'function') {
      return resource instanceof type
        ? resource
        : Object.assign(Object.create(type.prototype), resource);
    }
    const copy = Object.assign(Object.create(Object.getPrototypeOf(resource)), resource);
    return caslSubject(type, copy);
  }

  private isClass(value: unknown): boolean {
    return (
      typeof value === 'function' && /^class[\s{]/.test(Function.prototype.toString.call(value))
    );
  }

  private async instanceOf<T>(ref: unknown): Promise<T> {
    if (typeof ref !== 'function') return ref as T;
    if (!this.instances.has(ref)) {
      this.instances.set(ref, await resolveInstance(this.moduleRef, ref as Type<T>));
    }
    return this.instances.get(ref) as T;
  }
}
