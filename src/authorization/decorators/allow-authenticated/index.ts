import { SetMetadata } from '@nestjs/common';

export const ALLOW_AUTHENTICATED_KEY = 'allowAuthenticated';

/**
 * @AllowAuthenticated()
 * Any authenticated user may access the route. Use it to opt a route out of the
 * default-deny behaviour of the AuthorizationGuard without making it public.
 */
export const AllowAuthenticated = () => SetMetadata(ALLOW_AUTHENTICATED_KEY, true);
