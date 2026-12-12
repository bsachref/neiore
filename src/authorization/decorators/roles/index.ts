import { SetMetadata } from '@nestjs/common';

export const ROLES_KEY = 'roles';

/**
 * @Roles('admin', 'editor') - the user must have at least one of the roles.
 */
export const Roles = (...roles: string[]) => SetMetadata(ROLES_KEY, roles);
