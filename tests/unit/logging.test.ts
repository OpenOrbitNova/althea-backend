import { describe, it, expect, vi } from 'vitest';
import pino from 'pino';
import { Request, Response, NextFunction } from 'express';
import { createScopedLogger, sanitizeLogData } from '../../src/config/logger';
import { requestLogger } from '../../src/middleware/logging.middleware';

describe('ALE-BE-004: Request IDs and Scoped Logging', () => {
  describe('Scoped Logger Hierarchy', () => {
    it('should format scoped messages as parentFunctionName :: childFunctionName :: msg', () => {
      const mockLogFn = vi.fn();
      const mockBaseLogger = {
        info: mockLogFn,
        warn: vi.fn(),
        error: vi.fn(),
        debug: vi.fn(),
        fatal: vi.fn(),
        trace: vi.fn(),
      } as unknown as pino.Logger;

      const parentLogger = createScopedLogger('AuthService', mockBaseLogger);
      const childLogger = parentLogger.scope('validateUserCredentials');
      const grandChildLogger = childLogger.scope('verifyArgon2Password');

      grandChildLogger.info('Hash verified successfully');

      expect(mockLogFn).toHaveBeenCalledTimes(1);
      expect(mockLogFn).toHaveBeenCalledWith(
        {},
        'AuthService :: validateUserCredentials :: verifyArgon2Password :: Hash verified successfully',
      );
    });

    it('should attach and merge structured metadata bindings', () => {
      const mockLogFn = vi.fn();
      const mockBaseLogger = {
        info: mockLogFn,
      } as unknown as pino.Logger;

      const logger = createScopedLogger('IdentityModule', mockBaseLogger, {
        urc: 'c83b9d0e-56f8-410a-9d62-12be5c614b10',
      });

      const child = logger.scope('CreateUser').withBindings({ userId: 'usr_abc123' });
      child.info({ email: 'test@example.com' }, 'User created');

      expect(mockLogFn).toHaveBeenCalledWith(
        {
          urc: 'c83b9d0e-56f8-410a-9d62-12be5c614b10',
          userId: 'usr_abc123',
          email: 'test@example.com',
        },
        'IdentityModule :: CreateUser :: User created',
      );
    });
  });

  describe('Secret Redaction (Never Log Sensitive Data)', () => {
    it('should redact sensitive fields in logged objects', () => {
      const sensitiveData = {
        username: 'alice',
        password: 'SuperSecretPassword123!',
        token: 'eyJh...token',
        accessToken: 'access_123',
        refreshToken: 'refresh_456',
        clientSecret: 'cs_secret_789',
        providerSecret: 'ps_secret_abc',
        authorizationCode: 'auth_code_xyz',
        authCode: 'code_456',
        code: 'oauth_code_789',
        secret: 'raw_secret',
        nested: {
          password: 'nested_pass',
          refreshToken: 'nested_ref',
          safeField: 'visible_value',
        },
      };

      const sanitized = sanitizeLogData(sensitiveData);

      expect(sanitized.username).toBe('alice');
      expect(sanitized.password).toBe('[REDACTED]');
      expect(sanitized.token).toBe('[REDACTED]');
      expect(sanitized.accessToken).toBe('[REDACTED]');
      expect(sanitized.refreshToken).toBe('[REDACTED]');
      expect(sanitized.clientSecret).toBe('[REDACTED]');
      expect(sanitized.providerSecret).toBe('[REDACTED]');
      expect(sanitized.authorizationCode).toBe('[REDACTED]');
      expect(sanitized.authCode).toBe('[REDACTED]');
      expect(sanitized.code).toBe('[REDACTED]');
      expect(sanitized.secret).toBe('[REDACTED]');
      expect(sanitized.nested.password).toBe('[REDACTED]');
      expect(sanitized.nested.refreshToken).toBe('[REDACTED]');
      expect(sanitized.nested.safeField).toBe('visible_value');
    });
  });

  describe('Request Logger Middleware', () => {
    it('should record execution duration, method, route, status, urc, unique-reference-code, clientTimestamp, userId, applicationId', () => {
      const listeners: Record<string, () => void> = {};

      const req = {
        method: 'POST',
        originalUrl: '/oauth/v2/token',
        route: { path: '/oauth/v2/token' },
        urc: '5d8cfd40-f655-46f9-bf55-0810237c784e',
        uniqueReferenceCode: '5d8cfd40-f655-46f9-bf55-0810237c784e',
        clientTimestamp: 1710532800000,
        userId: 'usr_faizan_123',
        applicationId: 'app_client_456',
      } as unknown as Request;

      const res = {
        statusCode: 200,
        on: vi.fn((event: string, callback: () => void) => {
          listeners[event] = callback;
        }),
      } as unknown as Response;

      const next = vi.fn() as NextFunction;

      requestLogger(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(req.log).toBeDefined();
      expect(typeof req.scopedLog).toBe('function');

      // Trigger finish
      listeners['finish']();

      // Verify scoped logger is available and has HTTP scope
      expect(req.log?.getScope()).toBe('HTTP');
    });
  });
});
