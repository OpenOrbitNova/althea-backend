import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/server';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { Session, ApplicationSession } from '../../src/modules/sessions/models';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { AuditLog } from '../../src/modules/audit/models';

describe('ALE-BE-019: Password Login API (POST /api/v1/auth/login)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);
    vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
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

  it('should return generic 401 error when email does not exist (anti-enumeration)', async () => {
    vi.spyOn(User, 'findOne').mockResolvedValue(null);
    const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue(
      {} as unknown as InstanceType<typeof AuditLog>,
    );

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'nonexistent@example.com',
        password: 'Password123!',
      });

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    expect(response.body.error.message).toBe('Invalid email or password');
    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'LOGIN_FAILED',
      }),
    );
  });
});

describe('ALE-BE-019 & Session Lifecycle: Authenticated Endpoints', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);
    vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
  });

  describe('GET /api/v1/auth/me', () => {
    it('should return user profile and session data when authenticated via x-session-id', async () => {
      const mockSession = {
        sessionId: 'ses_active123',
        userId: '672b1234567890abcdef1234',
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        lastActiveAt: new Date(),
        save: vi.fn().mockResolvedValue(true),
      };
      const mockUser = {
        _id: '672b1234567890abcdef1234',
        email: 'alice@example.com',
        username: 'alice',
        firstName: 'Alice',
        lastName: 'Smith',
        displayName: 'Alice Smith',
        status: 'ACTIVE',
        emailVerified: true,
        createdAt: new Date(),
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);

      const response = await request(app)
        .get('/api/v1/auth/me')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active123');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.user.email).toBe('alice@example.com');
      expect(response.body.data.user.firstName).toBe('Alice');
      expect(response.body.data.session.sessionId).toBe('ses_active123');
      expect(mockSession.save).toHaveBeenCalled();
    });

    it('should return 401 when no session credentials are provided', async () => {
      const response = await request(app)
        .get('/api/v1/auth/me')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('should return 401 when session does not exist or has expired', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/api/v1/auth/me')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', 'Bearer invalid_ses');

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
      expect(response.body.error.message).toContain('Invalid or expired session');
    });
  });

  describe('POST /api/v1/auth/logout', () => {
    it('should revoke session, record audit log, and clear cookie', async () => {
      const mockSession = {
        sessionId: 'ses_to_revoke',
        userId: '672b1234567890abcdef1234',
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        lastActiveAt: new Date(),
        save: vi.fn().mockResolvedValue(true),
      };
      const mockUser = {
        _id: '672b1234567890abcdef1234',
        email: 'alice@example.com',
        status: 'ACTIVE',
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as unknown as InstanceType<typeof User>);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_to_revoke');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.message).toBe('Logged out successfully');
      expect(mockSession.save).toHaveBeenCalled();
      expect(mockSession.status).toBe('REVOKED');
      expect(mockSession.revokedReason).toBe('USER_LOGOUT');
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'LOGOUT',
        }),
      );
    });

    it('should reject logout when unauthenticated', async () => {
      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });
  });
});
