import { SetMetadata, Type } from '@nestjs/common';
import { ResourceLoader, ResourceResolver } from '../../authorization.types';

export const RESOURCE_KEY = 'resource';

interface TenantOwnership {
  /**
   * With tenancy enabled, an entity must carry the owning tenant and it must equal the current
   * tenant, otherwise the request fails closed. Set to `false` only for resources that are
   * deliberately shared across tenants (for example a global catalogue).
   */
  tenantScoped?: boolean;
  /** Entity property holding the owning tenant. Defaults to `authorization.tenancy.resourceProperty`. */
  tenantProperty?: string;
}

export type ResourceOptions =
  | ({
      source: 'params' | 'body' | 'query';
      /** Property to read from the source; the whole source when omitted. */
      property?: string;
      /**
       * Loads the entity from the extracted value. Loaders receive the trusted tenant and user and
       * must scope their query with them.
       */
      loader?: Type<ResourceLoader> | ResourceLoader;
      /**
       * Without a loader the "resource" is just what the client sent, which an attacker controls.
       * Authorization then fails closed unless this is `true`, which you should only set when the
       * rule validates the input itself and never treats it as proof of ownership.
       */
      allowUntrustedInput?: boolean;
    } & TenantOwnership)
  | ({ resolver: Type<ResourceResolver> | ResourceResolver } & TenantOwnership);

/**
 * @Resource() - describes how to obtain the resource that rules, conditions, abilities and
 * policies are evaluated against.
 *
 * @Resource({ source: 'params', property: 'id', loader: ArticleLoader })
 * @Resource({ resolver: MyResolver })
 */
export const Resource = (options: ResourceOptions) => SetMetadata(RESOURCE_KEY, options);
