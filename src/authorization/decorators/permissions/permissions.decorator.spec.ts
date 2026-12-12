import { Permissions, PERMISSIONS_KEY } from './index';

describe('Permissions Decorator', () => {
  it('should attach permissions metadata to a class or method', () => {
    class TestClass {
      @Permissions('read', 'write')
      testMethod() {}
    }

    const testInstance = new TestClass();
    const metadata = Reflect.getMetadata(PERMISSIONS_KEY, testInstance.testMethod);

    expect(metadata).toEqual(['read', 'write']);
  });
});
