import { describe, it, expect, vi } from 'vitest';
import { Request, Response, NextFunction } from 'express';
import {
  AppError,
  BadRequestError,
  ValidationError,
  AuthenticationError,
  AuthorizationError,
  NotFoundError,
  ConflictError,
  RateLimitError,
  InternalServerError,
} from '../../src/shared/errors';
import { errorHandler, notFoundHandler } from '../../src/middleware/error.middleware';
import * as configModule from '../../src/config';

describe('ALE-BE-003: Standardized API Errors', () => {
  describe('Error Classes Hierarchy', () => {
    it('ValidationError creates 400 VALIDATION_ERROR with details', () => {
      const err = new ValidationError('Invalid inputs', [
        { field: 'email', message: 'Invalid email' },
      ]);
      expect(err.statusCode).toBe(400);
      expect(err.code).toBe('VALIDATION_ERROR');
      expect(err.message).toBe('Invalid inputs');
      expect(err.details).toEqual([{ field: 'email', message: 'Invalid email' }]);
      expect(err).toBeInstanceOf(AppError);
    });

    it('BadRequestError creates 400 INVALID_REQUEST', () => {
      const err = new BadRequestError('Bad payload');
      expect(err.statusCode).toBe(400);
      expect(err.code).toBe('INVALID_REQUEST');
      expect(err.message).toBe('Bad payload');
    });

    it('AuthenticationError creates 401 AUTHENTICATION_ERROR', () => {
      const err = new AuthenticationError('Token expired');
      expect(err.statusCode).toBe(401);
      expect(err.code).toBe('AUTHENTICATION_ERROR');
    });

    it('AuthorizationError creates 403 AUTHORIZATION_ERROR', () => {
      const err = new AuthorizationError('Forbidden resource');
      expect(err.statusCode).toBe(403);
      expect(err.code).toBe('AUTHORIZATION_ERROR');
    });

    it('NotFoundError creates 404 NOT_FOUND', () => {
      const err = new NotFoundError('User not found');
      expect(err.statusCode).toBe(404);
      expect(err.code).toBe('NOT_FOUND');
    });

    it('ConflictError creates 409 CONFLICT', () => {
      const err = new ConflictError('User already exists');
      expect(err.statusCode).toBe(409);
      expect(err.code).toBe('CONFLICT');
    });

    it('RateLimitError creates 429 RATE_LIMIT_EXCEEDED', () => {
      const err = new RateLimitError();
      expect(err.statusCode).toBe(429);
      expect(err.code).toBe('RATE_LIMIT_EXCEEDED');
      expect(err.message).toBe('Too many requests, please try again later');
    });

    it('InternalServerError creates 500 INTERNAL_SERVER_ERROR', () => {
      const err = new InternalServerError('Database failure');
      expect(err.statusCode).toBe(500);
      expect(err.code).toBe('INTERNAL_SERVER_ERROR');
      expect(err.isOperational).toBe(false);
    });
  });

  describe('Error Middleware Formatting', () => {
    const createMockReqRes = (urc: string = '997e3eb5-4309-4bfd-a1c6-2c9bb5fc57d3') => {
      const req = {
        urc,
        method: 'POST',
        originalUrl: '/api/v1/auth',
      } as unknown as Request;

      const res = {
        status: vi.fn().mockReturnThis(),
        json: vi.fn().mockReturnThis(),
      } as unknown as Response;

      const next = vi.fn() as NextFunction;

      return { req, res, next };
    };

    it('should format AppError into standardized envelope with code, message, requestId and details', () => {
      const { req, res, next } = createMockReqRes('req-1234');
      const err = new ConflictError('Email already registered', { email: 'user@example.com' });

      errorHandler(err, req, res, next);

      expect(res.status).toHaveBeenCalledWith(409);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          error: expect.objectContaining({
            code: 'CONFLICT',
            message: 'Email already registered',
            requestId: 'req-1234',
            details: { email: 'user@example.com' },
          }),
        }),
      );
    });

    it('should never expose stack traces in production', () => {
      const { req, res, next } = createMockReqRes('req-prod');
      const err = new Error('Sensitive database connection failed: secret_credentials_at_ip');

      // Mock production config
      const originalGetConfig = configModule.getConfig;
      vi.spyOn(configModule, 'getConfig').mockReturnValue({
        ...originalGetConfig(),
        isProduction: true,
      });

      errorHandler(err, req, res, next);

      expect(res.status).toHaveBeenCalledWith(500);
      expect(res.json).toHaveBeenCalledWith({
        error: {
          code: 'INTERNAL_SERVER_ERROR',
          message: 'An internal server error occurred',
          requestId: 'req-prod',
        },
      });

      const responsePayload = vi.mocked(res.json).mock.calls[0][0];
      expect(responsePayload.error.stack).toBeUndefined();

      vi.restoreAllMocks();
    });

    it('should expose stack traces in non-production environments', () => {
      const { req, res, next } = createMockReqRes('req-dev');
      const err = new Error('Development debugging error');

      errorHandler(err, req, res, next);

      const responsePayload = vi.mocked(res.json).mock.calls[0][0];
      expect(responsePayload.error.stack).toBeDefined();
    });

    it('should format 404 NotFoundHandler into standardized API error structure', () => {
      const { req, res } = createMockReqRes('req-not-found');

      notFoundHandler(req, res);

      expect(res.status).toHaveBeenCalledWith(404);
      expect(res.json).toHaveBeenCalledWith({
        error: {
          code: 'NOT_FOUND',
          message: 'Route POST /api/v1/auth not found',
          requestId: 'req-not-found',
        },
      });
    });
  });
});
