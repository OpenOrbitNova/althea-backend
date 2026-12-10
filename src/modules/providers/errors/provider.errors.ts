import { AppError } from '../../../shared/errors';

/**
 * Base error for all provider-related exceptions.
 */
export class ProviderError extends AppError {
  constructor(
    message: string,
    statusCode: number = 500,
    code: string = 'PROVIDER_ERROR',
    details?: unknown,
  ) {
    super(message, statusCode, code, details);
  }
}

/**
 * Thrown when an unknown or unregistered provider type is requested.
 */
export class ProviderNotFoundError extends ProviderError {
  constructor(providerType: string, details?: unknown) {
    super(`Identity provider '${providerType}' is not supported or not registered`, 404, 'PROVIDER_NOT_FOUND', details);
  }
}

/**
 * Thrown when provider credentials or parameters are missing or invalid.
 */
export class ProviderConfigurationError extends ProviderError {
  constructor(message: string, details?: unknown) {
    super(message, 400, 'PROVIDER_CONFIGURATION_ERROR', details);
  }
}

/**
 * Thrown when external authorization or profile token exchange fails authentication.
 */
export class ProviderAuthenticationError extends ProviderError {
  constructor(message: string = 'External provider authentication failed', details?: unknown) {
    super(message, 401, 'PROVIDER_AUTHENTICATION_ERROR', details);
  }
}

/**
 * Thrown when an upstream provider API fails or times out.
 */
export class ProviderCommunicationError extends ProviderError {
  constructor(message: string = 'Failed to communicate with external identity provider', details?: unknown) {
    super(message, 502, 'PROVIDER_COMMUNICATION_ERROR', details);
  }
}

/**
 * Thrown when an invalid or expired OAuth authorization code is provided.
 */
export class InvalidAuthorizationCodeError extends ProviderError {
  constructor(message: string = 'Invalid or expired authorization code', details?: unknown) {
    super(message, 400, 'INVALID_AUTHORIZATION_CODE', details);
  }
}

/**
 * Thrown when attempting to register a provider type that is already registered.
 */
export class DuplicateProviderError extends ProviderError {
  constructor(providerType: string, details?: unknown) {
    super(`Identity provider '${providerType}' is already registered`, 409, 'DUPLICATE_PROVIDER', details);
  }
}

