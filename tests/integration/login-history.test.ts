/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { AuditLog } from '../../src/modules/audit/models';
import { Application } from '../../src/modules/applications/models';
import { Session } from '../../src/modules/sessions/models';
import { User } from '../../src/modules/identity/models';

describe('Epic 21: Login History API Integration Tests (ALE-BE-060)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const sessionId = 'ses_login_history_test_1';

  const validUrc = '00000000-0000-4000-8000-000000000001';
  const validTimestamp = Date.now().toString();

  const mockSession = {
    sessionId,
    userId,
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 86400000),
    lastActiveAt: new Date(),
  };

  const mockUser = {
    _id: userId,
    email: 'user@example.com',
    status: 'ACTIVE',
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
  });

  it('should reject unauthenticated request with 401', async () => {
    const response = await request(app)
      .get('/api/v1/users/me/login-history')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp);

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
  });

  it('should retrieve authenticated users login history with formatted device and application', async () => {
    const mockAppDoc = {
      _id: appId,
      name: 'Acme Storefront',
    };
    vi.spyOn(Application, 'find').mockReturnValue({
      select: vi.fn().mockResolvedValue([mockAppDoc]),
    } as any);

    const mockAuditEvents = [
      {
        _id: new Types.ObjectId(),
        eventId: 'evt_login_1',
        eventType: 'LOGIN_SUCCESS',
        userId,
        applicationId: appId,
        ipAddress: '198.51.100.1',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        status: 'SUCCESS',
        metadata: { authenticationMethod: 'PASSWORD' },
        createdAt: new Date('2026-11-06T14:32:00Z'),
      },
      {
        _id: new Types.ObjectId(),
        eventId: 'evt_login_2',
        eventType: 'LOGIN_FAILED',
        userId,
        ipAddress: '198.51.100.2',
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1',
        status: 'FAILURE',
        metadata: { reason: 'INVALID_PASSWORD' },
        createdAt: new Date('2026-11-06T10:15:00Z'),
      },
    ];

    vi.spyOn(AuditLog, 'find').mockReturnValue({
      sort: vi.fn().mockReturnValue({
        skip: vi.fn().mockReturnValue({
          limit: vi.fn().mockReturnValue({
            lean: vi.fn().mockResolvedValue(mockAuditEvents),
          }),
        }),
      }),
    } as any);

    vi.spyOn(AuditLog, 'countDocuments').mockResolvedValue(2);

    const response = await request(app)
      .get('/api/v1/users/me/login-history')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(200);
    expect(response.body.status).toBe('success');
    expect(response.body.data).toHaveLength(2);

    const [first, second] = response.body.data;
    expect(first.id).toBe('evt_login_1');
    expect(first.status).toBe('SUCCESS');
    expect(first.authenticationMethod).toBe('PASSWORD');
    expect(first.ipAddress).toBe('198.51.100.1');
    expect(first.userAgent).toBe('Chrome');
    expect(first.device).toBe('Chrome on macOS');
    expect(first.application).toEqual({
      id: appId.toString(),
      name: 'Acme Storefront',
    });

    expect(second.id).toBe('evt_login_2');
    expect(second.status).toBe('FAILURE');
    expect(second.device).toBe('Safari on iOS');

    expect(response.body.pagination).toEqual({
      page: 1,
      limit: 25,
      total: 2,
      totalPages: 1,
    });
  });

  it('should support pagination with page and limit parameters', async () => {
    vi.spyOn(Application, 'find').mockReturnValue({
      select: vi.fn().mockResolvedValue([]),
    } as any);

    const findSpy = vi.spyOn(AuditLog, 'find').mockReturnValue({
      sort: vi.fn().mockReturnValue({
        skip: vi.fn().mockReturnValue({
          limit: vi.fn().mockReturnValue({
            lean: vi.fn().mockResolvedValue([]),
          }),
        }),
      }),
    } as any);

    vi.spyOn(AuditLog, 'countDocuments').mockResolvedValue(50);

    const response = await request(app)
      .get('/api/v1/users/me/login-history?page=2&limit=10')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(200);
    expect(response.body.pagination.page).toBe(2);
    expect(response.body.pagination.limit).toBe(10);
    expect(response.body.pagination.total).toBe(50);
    expect(response.body.pagination.totalPages).toBe(5);

    // Verify filter queries only authenticated userId
    expect(findSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        userId,
      }),
    );
  });

  it('should return empty list when no login history exists', async () => {
    vi.spyOn(AuditLog, 'find').mockReturnValue({
      sort: vi.fn().mockReturnValue({
        skip: vi.fn().mockReturnValue({
          limit: vi.fn().mockReturnValue({
            lean: vi.fn().mockResolvedValue([]),
          }),
        }),
      }),
    } as any);

    vi.spyOn(AuditLog, 'countDocuments').mockResolvedValue(0);

    const response = await request(app)
      .get('/api/v1/users/me/login-history')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(200);
    expect(response.body.data).toEqual([]);
    expect(response.body.pagination.total).toBe(0);
  });
});
