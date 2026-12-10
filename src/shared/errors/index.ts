export type ErrorCode =
  | 'INVALID_REQUEST'
  | 'INVALID_GRANT'
  | 'VALIDATION_ERROR'
  | 'AUTHENTICATION_ERROR'
  | 'AUTHORIZATION_ERROR'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'RATE_LIMIT_EXCEEDED'
  | 'INTERNAL_SERVER_ERROR';

export interface ApiErrorResponse {
  error: {
    code: ErrorCode | string;
    message: string;
    requestId: string;
    details?: unknown;
    stack?: string;
  };
}

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: ErrorCode | string;
  public readonly details?: unknown;
  public readonly isOperational: boolean;

  constructor(
    message: string,
    statusCode: number = 500,
    code: ErrorCode | string = 'INTERNAL_SERVER_ERROR',
    details?: unknown,
    isOperational: boolean = true,
  ) {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
    this.isOperational = isOperational;

    Error.captureStackTrace(this, this.constructor);
  }
}

export class ValidationError extends AppError {
  constructor(message: string = 'Validation failed', details?: unknown) {
    super(message, 400, 'VALIDATION_ERROR', details);
  }
}

export class BadRequestError extends AppError {
  constructor(message: string = 'Invalid request', details?: unknown) {
    super(message, 400, 'INVALID_REQUEST', details);
  }
}

export class InvalidGrantError extends AppError {
  constructor(message: string = 'Invalid grant', details?: unknown) {
    super(message, 400, 'INVALID_GRANT', details);
  }
}

export class AuthenticationError extends AppError {
  constructor(message: string = 'Authentication required', details?: unknown) {
    super(message, 401, 'AUTHENTICATION_ERROR', details);
  }
}

export class AuthorizationError extends AppError {
  constructor(message: string = 'Insufficient permissions', details?: unknown) {
    super(message, 403, 'AUTHORIZATION_ERROR', details);
  }
}

export class ForbiddenError extends AuthorizationError {}

export class NotFoundError extends AppError {
  constructor(message: string = 'Resource not found', details?: unknown) {
    super(message, 404, 'NOT_FOUND', details);
  }
}

export class ConflictError extends AppError {
  constructor(
    message: string = 'Resource conflict',
    codeOrDetails?: ErrorCode | string | unknown,
    details?: unknown,
  ) {
    const isCode =
      typeof codeOrDetails === 'string' &&
      codeOrDetails === codeOrDetails.toUpperCase() &&
      codeOrDetails.includes('_');
    const code = isCode ? (codeOrDetails as string) : 'CONFLICT';
    const actualDetails = isCode ? details : codeOrDetails;
    super(message, 409, code, actualDetails);
  }
}

export class RateLimitError extends AppError {
  constructor(message: string = 'Too many requests, please try again later', details?: unknown) {
    super(message, 429, 'RATE_LIMIT_EXCEEDED', details);
  }
}

export class InternalServerError extends AppError {
  constructor(message: string = 'Internal server error occurred', details?: unknown) {
    super(message, 500, 'INTERNAL_SERVER_ERROR', details, false);
  }
}
