/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Session } from '../../src/modules/sessions/models/session.model';
import { ApplicationSession } from '../../src/modules/sessions/models/application-session.model';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { User } from '../../src/modules/identity/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 18: Session Management Integration Tests (ALE-BE-051 to ALE-BE-054)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const currentSessionId = 'ses_current_auth_1111';
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const mockUser = {
    _id: userId,
    email: 'faizan@example.com',
    status: 'ACTIVE',
  };

  const mockCurrentSessionDoc = {
    _id: new Types.ObjectId(),
    sessionId: currentSessionId,
    userId,
    status: 'ACTIVE',
    ipAddress: '127.0.0.1',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0',
    createdAt: new Date(),
    lastActiveAt: new Date(),
    expiresAt: new Date(Date.now() + 86400000),
    save: vi.fn().mockResolvedValue(true),
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    // Mock auth middleware lookup for current session
    vi.spyOn(Session, 'findOne').mockImplementation(((query: any) => {
      if (query?.sessionId === currentSessionId && query?.status === 'ACTIVE') {
        return Promise.resolve(mockCurrentSessionDoc);
      }
      return Promise.resolve(null);
    }) as any);

    vi.spyOn(User, 'findById').mockImplementation(((id: any) => {
      if (id?.toString() === userId.toString()) {
        return Promise.resolve(mockUser);
      }
      return Promise.resolve(null);
    }) as any);

    vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  describe('GET /api/v1/users/me/sessions (ALE-BE-052)', () => {
    it('rejects unauthenticated request with 401', async () => {
      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
    });

    it('returns active sessions belonging to the authenticated user and flags current session', async () => {
      const otherSessionDoc = {
        sessionId: 'ses_mobile_2222',
        userId,
        status: 'ACTIVE',
        ipAddress: '192.168.1.5',
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Safari/604.1',
        createdAt: new Date(Date.now() - 3600000),
        lastActiveAt: new Date(Date.now() - 1800000),
        expiresAt: new Date(Date.now() + 86400000),
        applicationId: {
          _id: new Types.ObjectId(),
          name: 'Acme Mobile App',
          slug: 'acme-mobile',
        },
      };

      const populateMock = vi.fn().mockResolvedValue([mockCurrentSessionDoc, otherSessionDoc]);
      const sortMock = vi.fn().mockReturnValue({ populate: populateMock });
      vi.spyOn(Session, 'find').mockReturnValue({ sort: sortMock } as any);

      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.sessions).toHaveLength(2);

      const [s1, s2] = response.body.data.sessions;
      expect(s1.sessionId).toBe(currentSessionId);
      expect(s1.current).toBe(true);
      expect(s1.device.browser).toBe('Chrome');
      expect(s1.device.os).toBe('macOS');

      expect(s2.sessionId).toBe('ses_mobile_2222');
      expect(s2.current).toBe(false);
      expect(s2.application.name).toBe('Acme Mobile App');
      expect(s2.device.browser).toBe('Safari');
      expect(s2.device.os).toBe('iOS');
    });
  });

  describe('DELETE /api/v1/users/me/sessions/:sessionId (ALE-BE-053)', () => {
    it('rejects unauthenticated request with 401', async () => {
      const response = await request(app)
        .delete('/api/v1/users/me/sessions/ses_some_id')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
    });

    it('rejects revocation of session belonging to another user with 404', async () => {
      vi.spyOn(Session, 'findOne').mockImplementation(((query: any) => {
        if (query?.sessionId === currentSessionId && query?.status === 'ACTIVE') {
          return Promise.resolve(mockCurrentSessionDoc);
        }
        if (query?.userId?.toString() === userId.toString() && query?.sessionId === 'ses_other_user_3333') {
          return Promise.resolve(null);
        }
        return Promise.resolve(null);
      }) as any);

      const response = await request(app)
        .delete('/api/v1/users/me/sessions/ses_other_user_3333')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId);

      expect(response.status).toBe(404);
      expect(response.body.error.message).toContain('Session not found');
    });

    it('successfully revokes a non-current session and invalidates refresh tokens', async () => {
      const targetSessionId = 'ses_device_to_kill';
      const targetDoc = {
        sessionId: targetSessionId,
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(Session, 'findOne').mockImplementation(((query: any) => {
        if (query?.sessionId === currentSessionId && query?.status === 'ACTIVE') {
          return Promise.resolve(mockCurrentSessionDoc);
        }
        if (query?.sessionId === targetSessionId && query?.userId?.toString() === userId.toString()) {
          return Promise.resolve(targetDoc);
        }
        return Promise.resolve(null);
      }) as any);

      const refreshTokensSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const appSessionSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .delete(`/api/v1/users/me/sessions/${targetSessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId);

      expect(response.status).toBe(200);
      expect(response.body.data.sessionId).toBe(targetSessionId);
      expect(response.body.data.isCurrentSession).toBe(false);
      expect(targetDoc.status).toBe('REVOKED');

      expect(refreshTokensSpy).toHaveBeenCalledWith(
        { sessionId: targetSessionId },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(appSessionSpy).toHaveBeenCalledWith(
        { sessionId: targetSessionId },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'SESSION_REVOKED',
          userId,
        }),
      );
    });

    it('revoking current session flags isCurrentSession: true and clears cookie', async () => {
      vi.spyOn(Session, 'findOne').mockImplementation(((query: any) => {
        if (query?.sessionId === currentSessionId) {
          return Promise.resolve(mockCurrentSessionDoc);
        }
        return Promise.resolve(null);
      }) as any);

      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .delete(`/api/v1/users/me/sessions/${currentSessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId);

      expect(response.status).toBe(200);
      expect(response.body.data.isCurrentSession).toBe(true);
      expect(response.headers['set-cookie']).toBeDefined();
    });
  });

  describe('POST /api/v1/users/me/sessions/revoke-all (ALE-BE-054)', () => {
    it('rejects unauthenticated request with 401', async () => {
      const response = await request(app)
        .post('/api/v1/users/me/sessions/revoke-all')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
    });

    it('revokes all sessions including current when excludeCurrentSession is false/omitted', async () => {
      const userSessions = [
        { sessionId: currentSessionId },
        { sessionId: 'ses_tablet_4444' },
      ];

      vi.spyOn(Session, 'find').mockReturnValue({
        select: vi.fn().mockResolvedValue(userSessions),
      } as any);

      const sessionUpdateSpy = vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      const refreshUpdateSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/api/v1/users/me/sessions/revoke-all')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId)
        .send({});

      expect(response.status).toBe(200);
      expect(response.body.data.revokedCount).toBe(2);
      expect(response.body.data.currentSessionRevoked).toBe(true);
      expect(response.headers['set-cookie']).toBeDefined(); // Clears cookie

      expect(sessionUpdateSpy).toHaveBeenCalledWith(
        { sessionId: { $in: [currentSessionId, 'ses_tablet_4444'] } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(refreshUpdateSpy).toHaveBeenCalledWith(
        { sessionId: { $in: [currentSessionId, 'ses_tablet_4444'] } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ALL_SESSIONS_REVOKED',
          userId,
        }),
      );
    });

    it('excludes current session when excludeCurrentSession is true', async () => {
      const otherSessions = [{ sessionId: 'ses_tablet_4444' }];

      const findSpy = vi.spyOn(Session, 'find').mockReturnValue({
        select: vi.fn().mockResolvedValue(otherSessions),
      } as any);

      vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/api/v1/users/me/sessions/revoke-all')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', currentSessionId)
        .send({ excludeCurrentSession: true });

      expect(response.status).toBe(200);
      expect(response.body.data.revokedCount).toBe(1);
      expect(response.body.data.currentSessionRevoked).toBe(false);

      expect(findSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          sessionId: { $ne: currentSessionId },
        }),
      );
    });
  });
});
