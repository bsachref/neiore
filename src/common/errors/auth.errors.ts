import { HttpException, HttpStatus } from '@nestjs/common';

/**
 * AuthenticationRequiredException
 * Thrown when a route requires authentication but no user is present
 */
export class AuthenticationRequiredException extends HttpException {
  constructor(message = 'Authentication required') {
    super(message, HttpStatus.UNAUTHORIZED);
  }
}

/**
 * AuthenticationFailedException
 * Thrown when authentication fails (invalid credentials, token, etc.)
 */
export class AuthenticationFailedException extends HttpException {
  constructor(message = 'Authentication failed') {
    super(message, HttpStatus.UNAUTHORIZED);
  }
}

/**
 * InvalidTokenException
 * Thrown when a token is invalid, expired, or malformed
 */
export class InvalidTokenException extends HttpException {
  constructor(message = 'Invalid or expired token') {
    super(message, HttpStatus.UNAUTHORIZED);
  }
}

/**
 * AuthorizationDeniedException
 * Thrown when authorization is denied
 */
export class AuthorizationDeniedException extends HttpException {
  constructor(message = 'Authorization denied') {
    super(message, HttpStatus.FORBIDDEN);
  }
}

/**
 * InsufficientPermissionsException
 * Thrown when user lacks required permissions
 */
export class InsufficientPermissionsException extends HttpException {
  constructor(message = 'Insufficient permissions') {
    super(message, HttpStatus.FORBIDDEN);
  }
}
