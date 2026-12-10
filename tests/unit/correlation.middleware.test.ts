import { describe, it, expect, vi } from 'vitest';
import { Request, Response, NextFunction } from 'express';
import { validateCorrelationHeaders } from '../../src/middleware/correlation.middleware';

describe('Correlation Headers Middleware', () => {
  const validUrc = 'c3c0de68-1bf7-4950-891f-0e104f7a296b';
  const validClientTimestamp = '1710532800000';

  const createMockReqRes = (
    headers: Record<string, string>,
    method: string = 'GET',
    path: string = '/api/v1/auth/login',
  ) => {
    const req = {
      headers,
      method,
      path,
      originalUrl: path,
    } as unknown as Request;

    const res = {
      status: vi.fn().mockReturnThis(),
      json: vi.fn().mockReturnThis(),
      setHeader: vi.fn().mockReturnThis(),
    } as unknown as Response;

    const next = vi.fn() as NextFunction;

    return { req, res, next };
  };

  it('should immediately bypass correlation validation for browser CORS preflight OPTIONS requests', () => {
    const { req, res, next } = createMockReqRes({}, 'OPTIONS');

    validateCorrelationHeaders(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.status).not.toHaveBeenCalled();
  });

  it('should accept request when all compulsory headers are valid and matching', () => {
    const { req, res, next } = createMockReqRes({
      urc: validUrc,
      'unique-reference-code': validUrc,
      clienttimestamp: validClientTimestamp,
    });

    validateCorrelationHeaders(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.setHeader).toHaveBeenCalledWith('urc', validUrc);
    expect(res.setHeader).toHaveBeenCalledWith('unique-reference-code', validUrc);
    expect(req.urc).toBe(validUrc);
    expect(req.uniqueReferenceCode).toBe(validUrc);
    expect(req.clientTimestamp).toBe(1710532800000);
  });

  it('should reject request when headers are missing', () => {
    const { req, res, next } = createMockReqRes({});

    validateCorrelationHeaders(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: expect.objectContaining({
          code: 'INVALID_REQUEST',
          message: 'Compulsory headers validation failed',
          details: expect.arrayContaining([
            "Missing compulsory header 'urc'",
            "Missing compulsory header 'unique-reference-code'",
            "Missing compulsory header 'clientTimestamp'",
          ]),
        }),
      }),
    );
  });

  it('should reject request when urc is not a valid UUIDv4', () => {
    const { req, res, next } = createMockReqRes({
      urc: 'not-a-uuid',
      'unique-reference-code': 'not-a-uuid',
      clienttimestamp: validClientTimestamp,
    });

    validateCorrelationHeaders(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: expect.objectContaining({
          details: expect.arrayContaining([
            "Header 'urc' must be a valid UUID-v4",
            "Header 'unique-reference-code' must be a valid UUID-v4",
          ]),
        }),
      }),
    );
  });

  it('should reject request when unique-reference-code does not match urc', () => {
    const differentUrc = '8e5d3fc3-7d8b-4b2a-8991-9e20eb5f483d';
    const { req, res, next } = createMockReqRes({
      urc: validUrc,
      'unique-reference-code': differentUrc,
      clienttimestamp: validClientTimestamp,
    });

    validateCorrelationHeaders(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: expect.objectContaining({
          details: expect.arrayContaining([
            "Header 'unique-reference-code' must match header 'urc'",
          ]),
        }),
      }),
    );
  });

  it('should reject request when clientTimestamp is not a 13-digit number', () => {
    const { req, res, next } = createMockReqRes({
      urc: validUrc,
      'unique-reference-code': validUrc,
      clienttimestamp: '1710532800', // 10 digits
    });

    validateCorrelationHeaders(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: expect.objectContaining({
          details: expect.arrayContaining([
            "Header 'clientTimestamp' must be a 13-digit Unix millisecond timestamp",
          ]),
        }),
      }),
    );
  });

  it('should automatically populate correlation headers for OAuth callback routes without requiring client headers', () => {
    const { req, res, next } = createMockReqRes({}, 'GET', '/api/v1/auth/github/callback');

    validateCorrelationHeaders(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.status).not.toHaveBeenCalled();
    expect(req.urc).toBeDefined();
    expect(req.urc).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
    expect(req.uniqueReferenceCode).toBe(req.urc);
    expect(req.clientTimestamp).toBeGreaterThan(0);
    expect(res.setHeader).toHaveBeenCalledWith('urc', req.urc);
    expect(res.setHeader).toHaveBeenCalledWith('unique-reference-code', req.urc);
  });

  it('should preserve existing correlation headers on OAuth callback routes if supplied', () => {
    const { req, res, next } = createMockReqRes(
      {
        urc: validUrc,
        'unique-reference-code': validUrc,
        clienttimestamp: validClientTimestamp,
      },
      'GET',
      '/api/v1/auth/google/callback',
    );

    validateCorrelationHeaders(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(req.urc).toBe(validUrc);
    expect(req.uniqueReferenceCode).toBe(validUrc);
    expect(req.clientTimestamp).toBe(1710532800000);
  });
});
