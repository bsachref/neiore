import { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../../common/decorators/public.decorator';
import { validateConfig } from '../../config/configuration';
import { AuthGuard, GlobalAuthGuard } from './auth.guard';

function context(): ExecutionContext {
  return {
    getHandler: () => function handler() {},
    getClass: () => class Controller {},
  } as unknown as ExecutionContext;
}

describe('AuthGuard public and global behavior', () => {
  it('skips a public route without an explicitly selected strategy', async () => {
    const reflector = {
      getAllAndOverride: jest.fn((key: string) => (key === IS_PUBLIC_KEY ? true : undefined)),
    } as unknown as Reflector;
    const guard = new AuthGuard(reflector, validateConfig({}));
    await expect(guard.canActivate(context())).resolves.toBe(true);
  });

  it('keeps a public route available through the global guard', async () => {
    const reflector = {
      getAllAndOverride: jest.fn((key: string) => (key === IS_PUBLIC_KEY ? true : undefined)),
    } as unknown as Reflector;
    const guard = new GlobalAuthGuard(
      reflector,
      validateConfig({
        authentication: { globalGuard: true, jwt: { secret: 'k3y-s3cr3t-'.repeat(4) } },
      }),
    );
    await expect(guard.canActivate(context())).resolves.toBe(true);
  });

  it('does not apply global authentication when the feature is disabled', async () => {
    const reflector = { getAllAndOverride: jest.fn() } as unknown as Reflector;
    const guard = new GlobalAuthGuard(
      reflector,
      validateConfig({ authentication: { globalGuard: false } }),
    );
    await expect(guard.canActivate(context())).resolves.toBe(true);
  });
});
