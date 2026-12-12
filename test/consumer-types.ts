/**
 * Compile-time checks of the public typings, written the way applications use them
 * (README examples). Part of `yarn typecheck`; nothing here runs.
 */
import { Injectable } from '@nestjs/common';
import type { Request } from 'express';
import {
  AuthModule,
  AuthorizationService,
  AuthRequest,
  Authorize,
  CheckAbility,
  TenantResolver,
} from '../src';

class ConfigService {
  getOrThrow(): string {
    return 'x9y8-z7w6-'.repeat(4);
  }
}
class Article {
  id = '';
  constructor(public authorId?: string) {}
}

// forRootAsync with a typed injected service
export const asyncModule = AuthModule.forRootAsync({
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    authentication: { jwt: { secret: config.getOrThrow() } },
  }),
});

// framework requests can be passed to the library
declare const req: Request;
declare const service: AuthorizationService;
export const allowed = service.can({ id: '1' }, 'read', 'Article', { request: req });
export const asAuthRequest: AuthRequest = req;

// tenant resolvers can be typed with the framework request (class and function forms)
@Injectable()
export class HeaderTenantResolver implements TenantResolver {
  resolve(request: Request) {
    return request.headers['x-tenant'] as string;
  }
}
export const tenantModule = AuthModule.forRoot({
  authorization: {
    enabled: true,
    tenancy: { enabled: true, resolver: (r: Request) => r.headers['x-tenant'] as string },
  },
});

// class and string subjects
export class Controller {
  @Authorize({ action: 'read', subject: Article })
  @CheckAbility({ action: 'read', subject: Article }, { action: 'update', subject: 'Article' })
  handler() {}
}
