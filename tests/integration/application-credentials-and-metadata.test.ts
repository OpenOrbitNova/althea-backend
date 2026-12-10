/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application, ApplicationRedirectUri, ApplicationAllowedOrigin } from '../../src/modules/applications/models';
import { OrganizationMember } from '../../src/modules/organizations/models';
import { Session } from '../../src/modules/sessions/models';
import { User } from '../../src/modules/identity/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epics 26 & 27: Application Credentials & Integration Metadata (ALE-BE-070 & ALE-BE-071)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const orgId = new Types.ObjectId('672b1234567890abcdef5678');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const sessionId = 'ses_credentials_test_session_1';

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
    email: 'admin@acme.com',
    status: 'ACTIVE',
  };

  const mockAppDoc: any = {
    _id: appId,
    organizationId: orgId,
    name: 'Acme Dashboard',
    slug: 'acme-dashboard',
    clientId: 'alethia_app_1234567890abcdef',
    clientSecretHash: '$argon2id$v=19$m=65536,t=3,p=4$old_hash',
    status: 'ACTIVE',
    authMethods: ['PASSWORD', 'GOOGLE'],
    createdAt: new Date('2026-10-01'),
    updatedAt: new Date('2026-10-01'),
    save: vi.fn().mockResolvedValue(true),
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
  });

  describe('ALE-BE-070: Client Secret Rotation (POST /api/v1/applications/:applicationId/credentials/rotate)', () => {
    it('rejects unauthenticated requests with 401', async () => {
      const res = await request(app)
        .post(`/api/v1/applications/${appId}/credentials/rotate`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('rejects rotation if caller has VIEWER or MEMBER role with 403 Forbidden', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppDoc);
      // Member is only a VIEWER
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'VIEWER',
      } as any);

      const res = await request(app)
        .post(`/api/v1/applications/${appId}/credentials/rotate`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(res.body.error.message).toContain('Only organization owners and administrators');
    });

    it('rotates client secret for authorized ADMIN, returns plaintext secret once, and updates hash', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppDoc);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'ADMIN',
      } as any);

      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const res = await request(app)
        .post(`/api/v1/applications/${appId}/credentials/rotate`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(200);
      expect(res.body.status).toBe('success');
      expect(res.body.data.clientSecret).toMatch(/^alethia_sec_[a-f0-9]{48}$/);
      expect(res.body.data.rotatedAt).toBeDefined();

      // Hash was updated and saved
      expect(mockAppDoc.save).toHaveBeenCalled();
      expect(mockAppDoc.clientSecretHash).not.toBe('$argon2id$v=19$m=65536,t=3,p=4$old_hash');

      // Audit event was recorded
      expect(auditSpy).toHaveBeenCalled();
      const auditArgs = auditSpy.mock.calls[0][0] as any;
      expect(auditArgs.eventType).toBe('CLIENT_SECRET_ROTATED');
      // Secret is never leaked to audit logs
      expect(JSON.stringify(auditArgs)).not.toContain(res.body.data.clientSecret);
    });
  });

  describe('ALE-BE-071: Integration Metadata API (GET /api/v1/applications/:applicationId/integration)', () => {
    it('rejects unauthorized caller from another organization with 403', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppDoc);
      // Not a member
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .get(`/api/v1/applications/${appId}/integration`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('returns complete integration metadata without leaking secrets, hashes, or tokens', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppDoc);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'MEMBER',
      } as any);

      vi.spyOn(ApplicationRedirectUri, 'find').mockReturnValue({
        select: vi.fn().mockReturnThis(),
        lean: vi.fn().mockResolvedValue([{ uri: 'http://localhost:3000/callback' }]),
      } as any);

      vi.spyOn(ApplicationAllowedOrigin, 'find').mockReturnValue({
        select: vi.fn().mockReturnThis(),
        lean: vi.fn().mockResolvedValue([{ origin: 'http://localhost:3000' }]),
      } as any);

      const res = await request(app)
        .get(`/api/v1/applications/${appId}/integration`)
        .set('Authorization', `Bearer ${sessionId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(200);
      expect(res.body.status).toBe('success');
      const data = res.body.data;
      expect(data.applicationId).toBe(appId.toString());
      expect(data.clientId).toBe(mockAppDoc.clientId);
      expect(data.authorizationEndpoint).toContain('/oauth/authorize');
      expect(data.tokenEndpoint).toContain('/oauth/token');
      expect(data.userinfoEndpoint).toContain('/oauth/userinfo');
      expect(data.jwksEndpoint).toContain('/.well-known/jwks.json');
      expect(data.discoveryEndpoint).toContain('/.well-known/openid-configuration');
      expect(data.redirectUris).toEqual(['http://localhost:3000/callback']);
      expect(data.allowedOrigins).toEqual(['http://localhost:3000']);
      expect(data.authMethods).toEqual(['PASSWORD', 'GOOGLE']);

      // CRITICAL SECURITY: Never leak secrets, password hashes, or keys
      const rawText = JSON.stringify(res.body);
      expect(rawText).not.toContain('clientSecret');
      expect(rawText).not.toContain('clientSecretHash');
      expect(rawText).not.toContain('old_hash');
      expect(rawText).not.toContain('privateKey');
    });
  });
});
