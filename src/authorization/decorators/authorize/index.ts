import { SetMetadata } from '@nestjs/common';
import { AuthorizationOptions } from '../../../common/types/auth.types';

export const AUTHORIZE_KEY = 'authorize';

/**
 * @Authorize() - declarative authorization rules for a route or controller.
 *
 * @Authorize({ action: 'read', subject: 'Article' })
 * @Authorize({ anyOf: [{ role: 'admin' }, { action: 'update', subject: 'Article' }] })
 * @Authorize({ allOf: [{ permission: 'article.update' }, { condition: { authorId: '$user.id' } }] })
 *
 * Conditions need a resource (see @Resource) and fail when there is none.
 */
export const Authorize = (options: AuthorizationOptions) => SetMetadata(AUTHORIZE_KEY, options);
