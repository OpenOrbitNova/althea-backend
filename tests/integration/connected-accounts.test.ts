/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Session } from '../../src/modules/sessions/models';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { ExternalIdentity } from '../../src/modules/providers/models/external-identity.model';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 22: Connected Accounts API Integration Tests (ALE-BE-061)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const otherUserId = new Types.ObjectId('672b1234567890abcdef9999');
  const googleIdentityId = new Types.ObjectId('672b1234567890abcdef1111');
  const githubIdentityId = new Types.ObjectId('672b1234567890abcdef2222');
  const foreignIdentityId = new Types.ObjectId('672b1234567890abcdef3333');
  const sessionId = 'ses_identities_test_1';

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

  const mockGoogleIdentity = {
    _id: googleIdentityId,
    userId,
    provider: 'GOOGLE',
    providerUserId: 'google_sub_123',
    providerEmail: 'user@gmail.com',
    createdAt: new Date('2026-10-20T10:30:00Z'),
    updatedAt: new Date('2026-11-06T12:30:00Z'),
  };

  const mockGithubIdentity = {
    _id: githubIdentityId,
    userId,
    provider: 'GITHUB',
    providerUserId: 'github_id_456',
    providerEmail: 'user@github.com',
    createdAt: new Date('2026-10-25T11:00:00Z'),
    updatedAt: new Date('2026-11-05T15:00:00Z'),
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  describe('GET /api/v1/users/me/identities', () => {
    it('should reject unauthenticated caller with 401', async () => {
      const response = await request(app)
        .get('/api/v1/users/me/identities')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('should return connected external identities and password status', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({ userId } as any);
      vi.spyOn(ExternalIdentity, 'find').mockReturnValue({
        sort: vi.fn().mockResolvedValue([mockGoogleIdentity, mockGithubIdentity]),
      } as any);

      const response = await request(app)
        .get('/api/v1/users/me/identities')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.hasPassword).toBe(true);
      expect(response.body.data).toHaveLength(2);

      const [google, github] = response.body.data;
      expect(google).toEqual({
        id: googleIdentityId.toString(),
        provider: 'GOOGLE',
        email: 'user@gmail.com',
        connectedAt: expect.any(String),
        lastUsedAt: expect.any(String),
      });
      expect(github.provider).toBe('GITHUB');

      // Verify no provider tokens or secrets are exposed
      expect(google).not.toHaveProperty('accessToken');
      expect(google).not.toHaveProperty('refreshToken');
      expect(google).not.toHaveProperty('clientSecret');
    });
  });

  describe('DELETE /api/v1/users/me/identities/:identityId', () => {
    it('should disconnect identity when user has password enabled', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({ userId } as any);
      vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([mockGoogleIdentity] as any);
      const deleteSpy = vi.spyOn(ExternalIdentity, 'deleteOne').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .delete(`/api/v1/users/me/identities/${googleIdentityId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(deleteSpy).toHaveBeenCalledWith({ _id: googleIdentityId });
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'EXTERNAL_IDENTITY_UNLINKED',
          userId,
        }),
      );
    });

    it('should disconnect identity when user has multiple connected providers even without password', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(null); // No password
      vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([mockGoogleIdentity, mockGithubIdentity] as any); // 2 providers
      const deleteSpy = vi.spyOn(ExternalIdentity, 'deleteOne').mockResolvedValue({} as any);

      const response = await request(app)
        .delete(`/api/v1/users/me/identities/${googleIdentityId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(200);
      expect(deleteSpy).toHaveBeenCalledWith({ _id: googleIdentityId });
    });

    it('should reject removal when identity is the final authentication method (no password and 1 provider)', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(null); // No password
      vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([mockGoogleIdentity] as any); // Only 1 provider

      const response = await request(app)
        .delete(`/api/v1/users/me/identities/${googleIdentityId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('Cannot remove your only authentication method');
    });

    it('should reject attempt to disconnect an identity belonging to another user', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({ userId } as any);
      vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([mockGoogleIdentity] as any); // Caller's identities

      // Foreign identity exists in DB belonging to otherUserId
      vi.spyOn(ExternalIdentity, 'findById').mockResolvedValue({
        _id: foreignIdentityId,
        userId: otherUserId, // Different user!
        provider: 'GOOGLE',
      } as any);

      const response = await request(app)
        .delete(`/api/v1/users/me/identities/${foreignIdentityId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(403);
      expect(response.body.error.message).toContain('Cannot disconnect an identity belonging to another user');
    });

    it('should return 404 for unknown identity ID', async () => {
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({ userId } as any);
      vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([mockGoogleIdentity] as any);
      vi.spyOn(ExternalIdentity, 'findById').mockResolvedValue(null);

      const response = await request(app)
        .delete(`/api/v1/users/me/identities/${new Types.ObjectId().toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(404);
    });
  });
});
