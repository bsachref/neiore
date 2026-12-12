import { ModuleRef } from '@nestjs/core';
import { AbilityBuilder, createMongoAbility } from '@casl/ability';
import { AuthorizationMode } from '../common/types/auth.types';
import { validateConfig } from '../config/configuration';
import { AuthorizationService } from './authorization.service';
import { InsufficientPermissionsException } from '../common/errors/auth.errors';

class Article {
  constructor(public authorId?: string) {}
}

const factory = {
  createForUser: jest.fn((user: any) => {
    const { can, build } = new AbilityBuilder(createMongoAbility);
    can('read', 'Article');
    can('update', 'Article', { authorId: user.id });
    return build();
  }),
};

async function make(authorization: object = {}) {
  const config = validateConfig({
    authorization: { enabled: true, abilityFactory: factory, ...authorization },
  });
  const moduleRef = {
    get: jest.fn(() => {
      throw new Error('nope');
    }),
    create: jest.fn((c: any) => new c()),
  } as unknown as ModuleRef;
  const service = new AuthorizationService(config, moduleRef);
  await service.onModuleInit();
  return service;
}

const ctx = (resource?: unknown) => ({ user: { id: 'u1' }, request: {}, resource }) as any;
const user = { id: 'u1', roles: ['editor'], permissions: ['p1'] };

describe('AuthorizationService', () => {
  beforeEach(() => factory.createForUser.mockClear());

  describe('rules', () => {
    it('checks roles and permissions', async () => {
      const s = await make();
      expect(await s.evaluateRule(user, { role: 'editor' }, ctx())).toBe(true);
      expect(await s.evaluateRule(user, { role: 'admin' }, ctx())).toBe(false);
      expect(await s.evaluateRule(user, { permission: 'p1' }, ctx())).toBe(true);
      expect(await s.evaluateRule(user, { permission: 'p2' }, ctx())).toBe(false);
    });

    it('denies rules without criteria or with an incomplete CASL pair', async () => {
      const s = await make();
      expect(await s.evaluateRule(user, {}, ctx())).toBe(false);
      expect(await s.evaluateRule(user, { action: 'read' }, ctx())).toBe(false);
      expect(await s.evaluateRule(user, { subject: 'Article' }, ctx())).toBe(false);
    });

    it('requires all criteria of a rule (AND)', async () => {
      const s = await make();
      expect(await s.evaluateRule(user, { role: 'editor', permission: 'nope' }, ctx())).toBe(false);
      expect(
        await s.evaluateRule(user, { role: 'editor', action: 'read', subject: 'Article' }, ctx()),
      ).toBe(true);
    });

    it('denies conditions without a resource object and compares against $user paths', async () => {
      const s = await make();
      const rule = { condition: { authorId: '$user.id' } };
      expect(await s.evaluateRule(user, rule, ctx())).toBe(false);
      expect(await s.evaluateRule(user, rule, ctx('5'))).toBe(false);
      expect(await s.evaluateRule(user, rule, ctx({ authorId: 'u1' }))).toBe(true);
      expect(await s.evaluateRule(user, rule, ctx({ authorId: 'u2' }))).toBe(false);
      expect(await s.evaluateRule(user, rule, ctx({}))).toBe(false); // missing field never equals a missing user value
      expect(await s.evaluateRule({}, rule, ctx({}))).toBe(false);
    });

    it('combines own criteria, anyOf and allOf; empty groups deny', async () => {
      const s = await make();
      expect(
        await s.evaluateRules(
          user,
          { role: 'editor', anyOf: [{ role: 'x' }, { permission: 'p1' }] },
          ctx(),
        ),
      ).toBe(true);
      expect(
        await s.evaluateRules(user, { role: 'admin', anyOf: [{ permission: 'p1' }] }, ctx()),
      ).toBe(false);
      expect(
        await s.evaluateRules(user, { allOf: [{ role: 'editor' }, { permission: 'p1' }] }, ctx()),
      ).toBe(true);
      expect(
        await s.evaluateRules(user, { allOf: [{ role: 'editor' }, { permission: 'x' }] }, ctx()),
      ).toBe(false);
      expect(await s.evaluateRules(user, { anyOf: [] }, ctx())).toBe(false);
      expect(await s.evaluateRules(user, { allOf: [] }, ctx())).toBe(false);
      expect(await s.evaluateRules(user, {}, ctx())).toBe(false);
    });
  });

  describe('CASL', () => {
    it('does type-level checks without a resource and instance-level checks with one', async () => {
      const s = await make();
      const rule = { action: 'update', subject: 'Article' };
      expect(await s.evaluateRule(user, rule, ctx())).toBe(true);
      expect(await s.evaluateRule(user, rule, ctx({ authorId: 'u1' }))).toBe(true);
      expect(await s.evaluateRule(user, rule, ctx({ authorId: 'u2' }))).toBe(false);
    });

    it('does not mutate the loaded entity when tagging subjects', async () => {
      const s = await make();
      const entity = { authorId: 'u1' };
      await s.evaluateRule(user, { action: 'update', subject: 'Article' }, ctx(entity));
      expect(Object.getOwnPropertyNames(entity)).toEqual(['authorId']);
      expect(Object.getOwnPropertySymbols(entity)).toEqual([]);
    });

    it('supports class subjects', async () => {
      const s = await make({
        abilityFactory: {
          createForUser: (u: any) => {
            const { can, build } = new AbilityBuilder(createMongoAbility);
            can('delete', Article, { authorId: u.id });
            return build();
          },
        },
      });
      expect(await s.can(user, 'delete', new Article('u1'))).toBe(true);
      expect(await s.can(user, 'delete', new Article('u2'))).toBe(false);
      expect(
        await s.evaluateRule(user, { action: 'delete', subject: Article }, ctx({ authorId: 'u1' })),
      ).toBe(true);
    });

    it('assertCan throws a 403', async () => {
      const s = await make();
      await expect(s.assertCan(user, 'delete', 'Article')).rejects.toBeInstanceOf(
        InsufficientPermissionsException,
      );
      await expect(s.assertCan(user, 'read', 'Article')).resolves.toBeUndefined();
    });

    it('caches the ability per request (and per tenant)', async () => {
      const s = await make();
      const request = {};
      await s.createAbility(user, { request });
      await s.createAbility(user, { request });
      expect(factory.createForUser).toHaveBeenCalledTimes(1);
      await s.createAbility(user, { request, tenant: 'other' });
      expect(factory.createForUser).toHaveBeenCalledTimes(2);
      await s.createAbility(user, { request: {} });
      expect(factory.createForUser).toHaveBeenCalledTimes(3);
    });

    it('denies everything without a factory, and in custom mode', async () => {
      const none = await make({ abilityFactory: undefined });
      expect(await none.can(user, 'read', 'Article')).toBe(false);
      const custom = await make({ mode: AuthorizationMode.CUSTOM });
      expect(await custom.can(user, 'read', 'Article')).toBe(false);
      expect(factory.createForUser).not.toHaveBeenCalled();
    });

    it('passes the tenant and request to the factory', async () => {
      const s = await make();
      const request = {};
      await s.createAbility(user, { request, tenant: 't1' });
      expect(factory.createForUser).toHaveBeenCalledWith(user, { request, tenant: 't1' });
    });
  });

  describe('policies & tenancy', () => {
    it('evaluates policy instances and classes, requiring a strict true', async () => {
      const s = await make();
      class Yes {
        evaluate() {
          return true;
        }
      }
      class Truthy {
        evaluate() {
          return 'yes' as never;
        }
      }
      expect(await s.evaluatePolicy(new Yes(), ctx())).toBe(true);
      expect(await s.evaluatePolicy(Yes, ctx())).toBe(true);
      expect(await s.evaluatePolicy(Truthy, ctx())).toBe(false);
      await expect(s.evaluatePolicy({} as never, ctx())).rejects.toThrow('evaluate');
    });

    it('resolves tenants from classes, instances and functions', async () => {
      class R {
        resolve(req: any) {
          return req.t;
        }
      }
      for (const resolver of [R, new R(), (req: any) => req.t]) {
        const s = await make({ tenancy: { enabled: true, resolver } });
        expect(await s.resolveTenant({ t: 'acme' })).toBe('acme');
        expect(await s.resolveTenant({ t: '' })).toBeUndefined();
      }
      expect(await (await make()).resolveTenant({ t: 'x' })).toBeUndefined();
    });
  });
});
