import { RESOURCE_KEY, Resource } from './index';
import { Reflector } from '@nestjs/core';

describe('Resource Decorator', () => {
  it('should set resource metadata with params source', () => {
    class TestController {
      @Resource({ source: 'params', property: 'id' })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(RESOURCE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({ source: 'params', property: 'id' });
  });

  it('should set resource metadata with body source', () => {
    class TestController {
      @Resource({ source: 'body', property: 'articleId' })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(RESOURCE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({ source: 'body', property: 'articleId' });
  });

  it('should set resource metadata with query source', () => {
    class TestController {
      @Resource({ source: 'query', property: 'resourceId' })
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(RESOURCE_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual({ source: 'query', property: 'resourceId' });
  });
});
