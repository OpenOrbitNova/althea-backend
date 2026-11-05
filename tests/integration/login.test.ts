import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/server';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('ALE-BE-019: Password Login API (POST /api/v1/auth/login)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);
  });

  it('should authenticate user with valid credentials, establish session, and audit success', async () => {
    const mockUser = {
      _id: '672b1234567890abcdef1234',
      email: 'user@example.com',
      status: 'ACTIVE',
    };
    vi.spyOn(User, 'findOne').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);

    const mockCredential = {
      userId: mockUser._id,
      passwordHash: '$argon2id$mockhash',
      isLocked: vi.fn().mockReturnValue(false),
      verify: vi.fn().mockResolvedValue(true),
      resetFailedAttempts: vi.fn().mockResolvedValue(undefined),
    };
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(
      mockCredential as unknown as InstanceType<typeof PasswordCredential>,
    );

    const mockSession = {
      sessionId: 'ses_mock123456',
      userId: mockUser._id,
      status: 'ACTIVE',
      expiresAt: new Date(Date.now() + 7 * 86400000),
    };
    vi.spyOn(Session, 'create').mockResolvedValue(mockSession as unknown as InstanceType<typeof Session>);
    const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'user@example.com',
        password: 'ValidPassword123!',
      });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe('success');
    expect(response.body.data.session.sessionId).toBe('ses_mock123456');
    expect(response.headers['set-cookie']).toBeDefined();
    expect(response.headers['x-session-id']).toBe('ses_mock123456');

    expect(mockCredential.resetFailedAttempts).toHaveBeenCalled();
    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'LOGIN_SUCCESS',
        urc: validUrc,
      }),
    );
  });

  it('should reject login and track failed attempts when password does not match', async () => {
    const mockUser = {
      _id: '672b1234567890abcdef1234',
      email: 'user@example.com',
      status: 'ACTIVE',
    };
    vi.spyOn(User, 'findOne').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);

    const mockCredential = {
      userId: mockUser._id,
      passwordHash: '$argon2id$mockhash',
      isLocked: vi.fn().mockReturnValue(false),
      verify: vi.fn().mockResolvedValue(false),
      recordFailedAttempt: vi.fn().mockResolvedValue(undefined),
    };
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(
      mockCredential as unknown as InstanceType<typeof PasswordCredential>,
    );
    const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue(
      {} as unknown as InstanceType<typeof AuditLog>,
    );

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'user@example.com',
        password: 'WrongPassword!',
      });

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    expect(mockCredential.recordFailedAttempt).toHaveBeenCalledWith(5, 15 * 60 * 1000);
    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'LOGIN_FAILED',
      }),
    );
  });

  it('should reject login if account is locked due to too many attempts', async () => {
    const mockUser = {
      _id: '672b1234567890abcdef1234',
      email: 'locked@example.com',
      status: 'ACTIVE',
    };
    vi.spyOn(User, 'findOne').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);

    const mockCredential = {
      userId: mockUser._id,
      lockedUntil: new Date(Date.now() + 10 * 60 * 1000),
      isLocked: vi.fn().mockReturnValue(true),
    };
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(
      mockCredential as unknown as InstanceType<typeof PasswordCredential>,
    );

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'locked@example.com',
        password: 'Password123!',
      });

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    expect(response.body.error.message).toContain('Account is temporarily locked');
  });

  it('should reject login if user account is suspended', async () => {
    const mockUser = {
      _id: '672b1234567890abcdef1234',
      email: 'suspended@example.com',
      status: 'SUSPENDED',
    };
    vi.spyOn(User, 'findOne').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'suspended@example.com',
        password: 'Password123!',
      });

    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
    expect(response.body.error.message).toContain('Account is suspended');
  });
});
