/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { AuditLog } from '../../src/modules/audit/models';
import { auditService } from '../../src/modules/audit/services/audit.service';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { Session } from '../../src/modules/sessions/models';
import { User } from '../../src/modules/identity/models';

describe('Epic 24: Centralized Audit Service & API (ALE-BE-063 & ALE-BE-064)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const orgId = new Types.ObjectId('672b1234567890abcdef5678');
  const otherOrgId = new Types.ObjectId('672b1234567890abcdef9999');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const sessionId = 'ses_audit_test_session_1';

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
    email: 'audit.admin@example.com',
    status: 'ACTIVE',
  };

  const mockOrg = {
    _id: orgId,
    name: 'Acme Security Corp',
    slug: 'acme-security',
    status: 'ACTIVE',
  };

  const mockMembership = {
    organizationId: orgId,
    userId,
    role: 'ADMIN',
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
  });

  describe('ALE-BE-063: Centralized Audit Service Invariants', () => {
    it('creates standardized audit log entries with category, severity, and event ID', async () => {
      const createSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      await auditService.record({
        event: 'LOGIN_SUCCESS',
        userId,
        organizationId: orgId,
        applicationId: appId,
        sessionId: 'ses_abc',
        ipAddress: '127.0.0.1',
        userAgent: 'Mozilla/5.0',
        metadata: { loginType: 'password' },
      });

      expect(createSpy).toHaveBeenCalledTimes(1);
      const callArgs = createSpy.mock.calls[0][0] as any;
      expect(callArgs.eventId).toMatch(/^evt_[a-f0-9]{32}$/);
      expect(callArgs.eventType).toBe('LOGIN_SUCCESS');
      expect(callArgs.category).toBe('AUTHENTICATION');
      expect(callArgs.severity).toBe('LOW');
      expect(callArgs.status).toBe('SUCCESS');
      expect(callArgs.userId).toEqual(userId);
      expect(callArgs.organizationId).toEqual(orgId);
      expect(callArgs.metadata.loginType).toBe('password');
    });

    it('CRITICAL SECURITY: automatically sanitizes sensitive fields (passwords, tokens, secrets, codes) in metadata', async () => {
      const createSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      await auditService.record({
        event: 'OAUTH_TOKEN_ISSUED',
        organizationId: orgId,
        metadata: {
          password: 'plain_password_123',
          passwordHash: '$argon2id$v=19$m=65536...',
          accessToken: 'alethia_at_secrettoken',
          refreshToken: 'alethia_rt_secretrefresh',
          clientSecret: 'alethia_sec_secret',
          code: 'alethia_code_12345',
          safeField: 'visible_info',
        },
      });

      expect(createSpy).toHaveBeenCalledTimes(1);
      const callArgs = createSpy.mock.calls[0][0] as any;
      expect(callArgs.metadata.password).toBe('[REDACTED]');
      expect(callArgs.metadata.passwordHash).toBe('[REDACTED]');
      expect(callArgs.metadata.accessToken).toBe('[REDACTED]');
      expect(callArgs.metadata.refreshToken).toBe('[REDACTED]');
      expect(callArgs.metadata.clientSecret).toBe('[REDACTED]');
      expect(callArgs.metadata.code).toBe('[REDACTED]');
      expect(callArgs.metadata.safeField).toBe('visible_info');
    });

    it('fails safely without throwing when database connection is offline or creates fail', async () => {
      vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(0 as unknown as 0);
      const createSpy = vi.spyOn(AuditLog, 'create');

      // Should not throw
      await expect(
        auditService.record({
          event: 'LOGIN_FAILED',
          userId,
        }),
      ).resolves.not.toThrow();

      expect(createSpy).not.toHaveBeenCalled();
    });
  });

  describe('ALE-BE-064: Organization Audit Log API', () => {
    it('rejects unauthenticated requests with 401', async () => {
      const res = await request(app)
        .get(`/api/v1/organizations/${orgId}/audit-logs`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('rejects callers who are not members of the organization with 403 Forbidden (tenant isolation)', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as any);
      // Member not found in target organization
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .get(`/api/v1/organizations/${otherOrgId}/audit-logs`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('returns 404 if organization does not exist', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .get(`/api/v1/organizations/672b1234567890abcdef0000/audit-logs`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(404);
      expect(res.body.error.code).toBe('NOT_FOUND');
    });

    it('retrieves paginated and filtered audit events for authorized organization member', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership as any);

      const mockLogs = [
        {
          _id: new Types.ObjectId(),
          eventId: 'evt_1',
          eventType: 'LOGIN_SUCCESS',
          category: 'AUTHENTICATION',
          severity: 'LOW',
          status: 'SUCCESS',
          userId,
          organizationId: orgId,
          applicationId: appId,
          sessionId: 'ses_1',
          ipAddress: '192.168.1.1',
          userAgent: 'Chrome',
          metadata: { ip: '192.168.1.1' },
          createdAt: new Date(),
        },
      ];

      vi.spyOn(AuditLog, 'find').mockReturnValue({
        sort: vi.fn().mockReturnThis(),
        skip: vi.fn().mockReturnThis(),
        limit: vi.fn().mockReturnThis(),
        lean: vi.fn().mockResolvedValue(mockLogs),
      } as any);

      vi.spyOn(AuditLog, 'countDocuments').mockResolvedValue(1);

      const res = await request(app)
        .get(`/api/v1/organizations/${orgId}/audit-logs?category=AUTHENTICATION&page=1&limit=10`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(200);
      expect(res.body.status).toBe('success');
      expect(res.body.data).toHaveLength(1);
      expect(res.body.data[0].eventId).toBe('evt_1');
      expect(res.body.data[0].event).toBe('LOGIN_SUCCESS');
      expect(res.body.data[0].category).toBe('AUTHENTICATION');
      expect(res.body.pagination).toEqual({
        page: 1,
        limit: 10,
        total: 1,
        totalPages: 1,
      });
    });
  });
});
