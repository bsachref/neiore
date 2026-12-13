/** DI token for the validated module configuration. */
export const AUTH_MODULE_CONFIG = 'AUTH_MODULE_CONFIG';
/** DI token for the resolved UserResolver instance (if configured). */
export const USER_RESOLVER = 'USER_RESOLVER';
/** DI token for the resolved AbilityFactory instance (if configured). */
export const ABILITY_FACTORY = 'ABILITY_FACTORY';
/** DI token for the resolved TenantResolver instance (if configured). */
export const TENANT_RESOLVER = 'TENANT_RESOLVER';

/** DI token for the Passport instance that belongs to one Neiore module (never the global singleton). */
export const NEIORE_PASSPORT = 'NEIORE_PASSPORT';

/** Strategy names that custom providers may not reuse. */
export const RESERVED_STRATEGY_NAMES = ['jwt', 'session', 'local'];
