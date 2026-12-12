import { POLICY_KEY, Policy } from './index';
import { Reflector } from '@nestjs/core';
import { AuthorizationPolicy } from '../../authorization.types';

describe('Policy Decorator', () => {
  it('should set policy metadata with single policy', () => {
    const mockPolicy: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(true),
    };

    class TestController {
      @Policy(mockPolicy)
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(POLICY_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual([mockPolicy]);
  });

  it('should set policy metadata with multiple policies', () => {
    const mockPolicy1: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(true),
    };
    const mockPolicy2: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(false),
    };

    class TestController {
      @Policy(mockPolicy1, mockPolicy2)
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(POLICY_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual([mockPolicy1, mockPolicy2]);
  });

  it('should set policy metadata with three policies', () => {
    const mockPolicy1: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(true),
    };
    const mockPolicy2: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(true),
    };
    const mockPolicy3: AuthorizationPolicy = {
      evaluate: jest.fn().mockResolvedValue(true),
    };

    class TestController {
      @Policy(mockPolicy1, mockPolicy2, mockPolicy3)
      testMethod() {}
    }

    const reflector = new Reflector();
    const metadata = reflector.get(POLICY_KEY, TestController.prototype.testMethod);

    expect(metadata).toEqual([mockPolicy1, mockPolicy2, mockPolicy3]);
  });
});
