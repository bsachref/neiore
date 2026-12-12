import { Roles, ROLES_KEY } from './index';

describe('Roles Decorator', () => {
  it('should attach roles metadata to a class or method', () => {
    class TestClass {
      @Roles('admin', 'user')
      testMethod() {}
    }

    const testInstance = new TestClass();
    const metadata = Reflect.getMetadata(ROLES_KEY, testInstance.testMethod);

    expect(metadata).toEqual(['admin', 'user']);
  });
});
