import 'reflect-metadata';
import { CheckAbility, CHECK_ABILITY_KEY } from './index';

class Article {}

describe('@CheckAbility()', () => {
  it('stores the requirements as a list', () => {
    class C {
      @CheckAbility({ action: 'read', subject: 'Article' }, { action: 'update', subject: Article })
      handler() {}
    }
    expect(Reflect.getMetadata(CHECK_ABILITY_KEY, C.prototype.handler)).toEqual([
      { action: 'read', subject: 'Article' },
      { action: 'update', subject: Article },
    ]);
  });
});
