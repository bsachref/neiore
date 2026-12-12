import { SetMetadata } from '@nestjs/common';
import { PolicyRef } from '../../authorization.types';

export const POLICY_KEY = 'policies';

/**
 * @Policy() - applies custom policies. Pass classes (resolved with DI, may inject services) or
 * instances. Every policy must pass.
 */
export const Policy = (...policies: PolicyRef[]) => SetMetadata(POLICY_KEY, policies);
