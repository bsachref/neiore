import { ExecutionContext, Type } from '@nestjs/common';
import type { AnyAbility } from '@casl/ability';
import { AuthorizationContext, AuthRequest } from '../common/types/auth.types';

/** Extra information handed to the ability factory. */
export interface AbilityContext {
  tenant?: string;
  request?: AuthRequest;
}

/**
 * Ability factory interface.
 * Applications implement this to create CASL abilities for users. It can be a class (resolved with
 * dependency injection, so it may inject services) or an instance, and may be async.
 */
export interface AbilityFactory<TUser = any> {
  createForUser(user: TUser, context?: AbilityContext): AnyAbility | Promise<AnyAbility>;
}

/**
 * Authorization policy interface (used with @Policy()).
 */
export interface AuthorizationPolicy<TUser = any, TResource = any> {
  evaluate(context: AuthorizationContext<TUser, TResource>): boolean | Promise<boolean>;
}

/** A policy class (resolved with DI) or instance. */
export type PolicyRef = Type<AuthorizationPolicy> | AuthorizationPolicy;

/**
 * Trusted context handed to loaders and resolvers. `tenant` comes from the authenticated user (a
 * tenant named by the request is only accepted when it equals the user's own), never from request
 * input. A loader must use it to scope its query, for example `WHERE id = $1 AND tenant_id = $2`.
 */
export interface ResourceLoadContext {
  /** The current tenant when tenancy is enabled. */
  tenant?: string;
  /** The authenticated user. */
  user: unknown;
}

/**
 * Full custom resource resolver (used with @Resource({ resolver })).
 */
export interface ResourceResolver {
  resolve(context: ExecutionContext, load?: ResourceLoadContext): Promise<unknown> | unknown;
}

/**
 * Loads the entity identified by a request value (used with @Resource({ loader })).
 * Return null/undefined when the entity does not exist (the request then fails with 404).
 */
export interface ResourceLoader {
  load(
    id: unknown,
    context: ExecutionContext,
    load?: ResourceLoadContext,
  ): Promise<unknown> | unknown;
}

/** Resolves the current tenant from the request. */
export interface TenantResolver {
  resolve(request: AuthRequest): string | undefined | Promise<string | undefined>;
}
