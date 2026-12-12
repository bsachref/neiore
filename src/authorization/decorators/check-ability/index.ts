import { ClassType } from '../../../common/types/auth.types';
import { SetMetadata } from '@nestjs/common';

export const CHECK_ABILITY_KEY = 'checkAbility';

export interface AbilityRequirement {
  action: string;
  subject: string | ClassType;
}

/**
 * @CheckAbility() - requires the CASL ability of the user to allow every listed action.
 *
 * @CheckAbility({ action: 'update', subject: 'Article' })
 * @CheckAbility({ action: 'read', subject: Article }, { action: 'read', subject: 'Comment' })
 *
 * When a resource is available (see @Resource), the check is made against that resource.
 */
export const CheckAbility = (...requirements: AbilityRequirement[]) =>
  SetMetadata(CHECK_ABILITY_KEY, requirements);
