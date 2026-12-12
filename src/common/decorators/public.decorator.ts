import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'isPublic';

/**
 * @Public()
 * Marks a route or controller as public: authentication and authorization are skipped.
 */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);
