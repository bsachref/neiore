import { Module } from '@nestjs/common';
import { PassportModule } from '@nestjs/passport';
import { Passport } from 'passport';
import { NEIORE_PASSPORT } from '../common/constants';
import { StrategyRegistrar } from './strategy.registrar';

/**
 * AuthenticationModule - registers the configured Passport strategies.
 * It reads the validated configuration from the global AUTH_MODULE_CONFIG provider exported by
 * AuthModule, so it is not meant to be imported on its own.
 *
 * Strategies live on a Passport instance owned by this module (one per Nest application), not on
 * the process-wide Passport singleton, so several Neiore modules can coexist in one process.
 */
@Module({
  imports: [PassportModule],
  providers: [{ provide: NEIORE_PASSPORT, useFactory: () => new Passport() }, StrategyRegistrar],
  exports: [PassportModule, StrategyRegistrar, NEIORE_PASSPORT],
})
export class AuthenticationModule {}
