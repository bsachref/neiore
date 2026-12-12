import { AUTHORIZE_KEY, Authorize } from './index';
import { Reflector } from '@nestjs/core';

describe('Authorize Decorator', () => {
  it('should set authorize metadata with anyOf option', () => {
    class TestController {
      @Authorize({
        anyOf: [{ action: 'read', subject: 'Article' }],
      })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(AUTHORIZE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({
      anyOf: [{ action: 'read', subject: 'Article' }],
    });
  });

  it('should set authorize metadata with anyOf option with multiple rules', () => {
    class TestController {
      @Authorize({
        anyOf: [{ action: 'update', subject: 'Article' }, { role: 'admin' }],
      })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(AUTHORIZE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({
      anyOf: [{ action: 'update', subject: 'Article' }, { role: 'admin' }],
    });
  });

  it('should set authorize metadata with allOf option', () => {
    class TestController {
      @Authorize({
        allOf: [{ permission: 'article.update' }, { condition: { authorId: '$user.id' } }],
      })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(AUTHORIZE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({
      allOf: [{ permission: 'article.update' }, { condition: { authorId: '$user.id' } }],
    });
  });

  it('should set authorize metadata with empty anyOf', () => {
    class TestController {
      @Authorize({
        anyOf: [],
      })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(AUTHORIZE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({
      anyOf: [],
    });
  });

  it('should set authorize metadata with empty allOf', () => {
    class TestController {
      @Authorize({
        allOf: [],
      })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(AUTHORIZE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({
      allOf: [],
    });
  });
});
