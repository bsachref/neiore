import {
  AuthenticationRequiredException,
  AuthenticationFailedException,
  InvalidTokenException,
  AuthorizationDeniedException,
  InsufficientPermissionsException,
} from './auth.errors';

describe('Auth Errors', () => {
  describe('AuthenticationRequiredException', () => {
    it('should create exception with default message', () => {
      const exception = new AuthenticationRequiredException();
      expect(exception.message).toBe('Authentication required');
      expect(exception.getStatus()).toBe(401);
    });

    it('should create exception with custom message', () => {
      const exception = new AuthenticationRequiredException('Custom auth required');
      expect(exception.message).toBe('Custom auth required');
      expect(exception.getStatus()).toBe(401);
    });
  });

  describe('AuthenticationFailedException', () => {
    it('should create exception with default message', () => {
      const exception = new AuthenticationFailedException();
      expect(exception.message).toBe('Authentication failed');
      expect(exception.getStatus()).toBe(401);
    });

    it('should create exception with custom message', () => {
      const exception = new AuthenticationFailedException('Invalid credentials');
      expect(exception.message).toBe('Invalid credentials');
      expect(exception.getStatus()).toBe(401);
    });
  });

  describe('InvalidTokenException', () => {
    it('should create exception with default message', () => {
      const exception = new InvalidTokenException();
      expect(exception.message).toBe('Invalid or expired token');
      expect(exception.getStatus()).toBe(401);
    });

    it('should create exception with custom message', () => {
      const exception = new InvalidTokenException('Token expired');
      expect(exception.message).toBe('Token expired');
      expect(exception.getStatus()).toBe(401);
    });
  });

  describe('AuthorizationDeniedException', () => {
    it('should create exception with default message', () => {
      const exception = new AuthorizationDeniedException();
      expect(exception.message).toBe('Authorization denied');
      expect(exception.getStatus()).toBe(403);
    });

    it('should create exception with custom message', () => {
      const exception = new AuthorizationDeniedException('Access denied');
      expect(exception.message).toBe('Access denied');
      expect(exception.getStatus()).toBe(403);
    });
  });

  describe('InsufficientPermissionsException', () => {
    it('should create exception with default message', () => {
      const exception = new InsufficientPermissionsException();
      expect(exception.message).toBe('Insufficient permissions');
      expect(exception.getStatus()).toBe(403);
    });

    it('should create exception with custom message', () => {
      const exception = new InsufficientPermissionsException('Admin access required');
      expect(exception.message).toBe('Admin access required');
      expect(exception.getStatus()).toBe(403);
    });
  });
});
