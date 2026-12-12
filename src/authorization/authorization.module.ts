import { Module } from '@nestjs/common';
import { AuthorizationService } from './authorization.service';

/**
 * AuthorizationModule - CASL-based authorization services.
 * It reads the validated configuration from the global AUTH_MODULE_CONFIG provider exported by
 * AuthModule, so it is not meant to be imported on its own.
 */
@Module({
  providers: [AuthorizationService],
  exports: [AuthorizationService],
})
export class AuthorizationModule {}
