/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import { parseUserAgent } from '../../src/shared/utils/user-agent.util';
import { sessionService } from '../../src/modules/sessions/services/session.service';
import { Session } from '../../src/modules/sessions/models/session.model';
import { ApplicationSession } from '../../src/modules/sessions/models/application-session.model';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { User } from '../../src/modules/identity/models';
import { AuditLog } from '../../src/modules/audit/models';
import { AuthorizationError, NotFoundError } from '../../src/shared/errors';

describe('Epic 18: Session Service Unit Tests (ALE-BE-051 to ALE-BE-054)', () => {
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');

  const mockUser = {
    _id: userId,
    status: 'ACTIVE',
    email: 'user@example.com',
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
  });

  describe('User-Agent Parsing Utility', () => {
    it('detects Chrome on macOS desktop', () => {
      const ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
      const parsed = parseUserAgent(ua);
      expect(parsed.browser).toBe('Chrome');
      expect(parsed.os).toBe('macOS');
      expect(parsed.type).toBe('desktop');
    });

    it('detects Safari on iPhone mobile', () => {
      const ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1';
      const parsed = parseUserAgent(ua);
      expect(parsed.browser).toBe('Safari');
      expect(parsed.os).toBe('iOS');
      expect(parsed.type).toBe('mobile');
    });

    it('handles empty or missing user-agent safely', () => {
      const parsed = parseUserAgent(undefined);
      expect(parsed.browser).toBe('Unknown Browser');
      expect(parsed.os).toBe('Unknown OS');
      expect(parsed.type).toBe('other');
    });
  });

  describe('ALE-BE-051: Session Creation', () => {
    it('successfully creates an unpredictable session for active user and logs audit event', async () => {
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(Session, 'create').mockImplementation((data: any) => Promise.resolve(data as any));
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const session = await sessionService.createSession({
        userId,
        applicationId: appId,
        organizationId: orgId,
        ipAddress: '192.168.1.1',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0',
      });

      expect(session.sessionId).toMatch(/^ses_[A-Za-z0-9_-]+/);
      expect(session.status).toBe('ACTIVE');
      expect(session.userId).toEqual(userId);
      expect(session.applicationId).toEqual(appId);
      expect(session.expiresAt.getTime()).toBeGreaterThan(Date.now());
      expect(session.device).toContain('Chrome on macOS');

      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'SESSION_CREATED',
          status: 'SUCCESS',
          userId,
        }),
      );
    });

    it('rejects session creation for nonexistent user', async () => {
      vi.spyOn(User, 'findById').mockResolvedValue(null);

      await expect(
        sessionService.createSession({
          userId: new Types.ObjectId(),
        }),
      ).rejects.toThrow(NotFoundError);
    });

    it('rejects session creation for inactive/suspended user', async () => {
      vi.spyOn(User, 'findById').mockResolvedValue({
        _id: userId,
        status: 'SUSPENDED',
      } as any);

      await expect(
        sessionService.createSession({
          userId,
        }),
      ).rejects.toThrow(AuthorizationError);
    });
  });

  describe('ALE-BE-052: Session Listing', () => {
    it('returns active sessions and marks current session', async () => {
      const currentSessionId = 'ses_current_123';
      const mockSessions = [
        {
          sessionId: currentSessionId,
          userId,
          status: 'ACTIVE',
          ipAddress: '127.0.0.1',
          userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0',
          createdAt: new Date(),
          lastActiveAt: new Date(),
          expiresAt: new Date(Date.now() + 86400000),
          applicationId: null,
        },
        {
          sessionId: 'ses_other_456',
          userId,
          status: 'ACTIVE',
          ipAddress: '10.0.0.2',
          userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Safari/604.1',
          createdAt: new Date(Date.now() - 3600000),
          lastActiveAt: new Date(Date.now() - 1800000),
          expiresAt: new Date(Date.now() + 86400000),
          applicationId: {
            _id: appId,
            name: 'Acme Storefront',
            slug: 'acme-storefront',
          },
        },
      ];

      const populateMock = vi.fn().mockResolvedValue(mockSessions);
      const sortMock = vi.fn().mockReturnValue({ populate: populateMock });
      vi.spyOn(Session, 'find').mockReturnValue({ sort: sortMock } as any);

      const list = await sessionService.listUserSessions(userId, currentSessionId);

      expect(list).toHaveLength(2);
      expect(list[0].sessionId).toBe(currentSessionId);
      expect(list[0].current).toBe(true);
      expect(list[0].device.browser).toBe('Chrome');
      expect(list[0].device.os).toBe('macOS');

      expect(list[1].sessionId).toBe('ses_other_456');
      expect(list[1].current).toBe(false);
      expect(list[1].application?.name).toBe('Acme Storefront');
      expect(list[1].device.os).toBe('iOS');
      expect(list[1].device.type).toBe('mobile');
    });
  });

  describe('ALE-BE-053: Revoke Individual Session', () => {
    it('revokes session, invalidates refresh tokens, and emits audit event', async () => {
      const targetSessionId = 'ses_target_revoke_789';
      const mockSessionDoc = {
        sessionId: targetSessionId,
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSessionDoc as any);
      const refreshTokensSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const appSessionSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const result = await sessionService.revokeSession(userId, targetSessionId);

      expect(result.revoked).toBe(true);
      expect(result.sessionId).toBe(targetSessionId);
      expect(mockSessionDoc.status).toBe('REVOKED');

      expect(refreshTokensSpy).toHaveBeenCalledWith(
        { sessionId: targetSessionId },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(appSessionSpy).toHaveBeenCalledWith(
        { sessionId: targetSessionId },
        expect.objectContaining({ status: 'REVOKED', revokedReason: 'USER_REQUEST' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'SESSION_REVOKED',
          userId,
        }),
      );
    });

    it('rejects revocation when session does not belong to user (prevent cross-user revocation)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      await expect(
        sessionService.revokeSession(userId, 'ses_another_users_session'),
      ).rejects.toThrow(NotFoundError);
    });
  });

  describe('ALE-BE-054: Revoke All Sessions', () => {
    it('revokes all active sessions and invalidates refresh tokens', async () => {
      const activeSessions = [
        { sessionId: 'ses_1' },
        { sessionId: 'ses_2' },
        { sessionId: 'ses_3' },
      ];

      vi.spyOn(Session, 'find').mockReturnValue({
        select: vi.fn().mockResolvedValue(activeSessions),
      } as any);

      const sessionUpdateManySpy = vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      const refreshUpdateManySpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const appSessionSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const result = await sessionService.revokeAllSessions(userId);

      expect(result.revokedCount).toBe(3);
      expect(sessionUpdateManySpy).toHaveBeenCalledWith(
        { sessionId: { $in: ['ses_1', 'ses_2', 'ses_3'] } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(refreshUpdateManySpy).toHaveBeenCalledWith(
        { sessionId: { $in: ['ses_1', 'ses_2', 'ses_3'] } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(appSessionSpy).toHaveBeenCalledWith(
        { sessionId: { $in: ['ses_1', 'ses_2', 'ses_3'] } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ALL_SESSIONS_REVOKED',
          userId,
        }),
      );
    });

    it('can exclude current session when requested', async () => {
      const findSpy = vi.spyOn(Session, 'find').mockReturnValue({
        select: vi.fn().mockResolvedValue([{ sessionId: 'ses_other' }]),
      } as any);
      vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const result = await sessionService.revokeAllSessions(userId, {
        excludeSessionId: 'ses_current',
      });

      expect(result.revokedCount).toBe(1);
      expect(findSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          sessionId: { $ne: 'ses_current' },
        }),
      );
    });
  });

  describe('ALE-BE-055: Centralized Session Validation (validateSession)', () => {
    it('returns session and user for valid active session and touches lastActiveAt', async () => {
      const mockSessionDoc = {
        sessionId: 'ses_valid_123',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        lastActiveAt: new Date(Date.now() - 3600000),
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSessionDoc as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

      const result = await sessionService.validateSession('ses_valid_123');

      expect(result).not.toBeNull();
      expect(result?.session.sessionId).toBe('ses_valid_123');
      expect(result?.user.email).toBe('user@example.com');
      expect(mockSessionDoc.save).toHaveBeenCalled();
    });

    it('returns null for non-existent session', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const result = await sessionService.validateSession('ses_non_existent');

      expect(result).toBeNull();
    });

    it('returns null for empty or invalid session ID input', async () => {
      const result = await sessionService.validateSession('');
      expect(result).toBeNull();
    });

    it('returns null when user is inactive or deleted', async () => {
      const mockSessionDoc = {
        sessionId: 'ses_inactive_user',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      };
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSessionDoc as any);
      vi.spyOn(User, 'findById').mockResolvedValue({
        _id: userId,
        status: 'SUSPENDED',
      } as any);

      const result = await sessionService.validateSession('ses_inactive_user');

      expect(result).toBeNull();
    });
  });
});

