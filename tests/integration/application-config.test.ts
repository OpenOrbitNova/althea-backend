import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { OrganizationMember } from '../../src/modules/organizations/models';
import {
  Application,
  ApplicationRedirectUri,
  ApplicationAllowedOrigin,
} from '../../src/modules/applications/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 7: Application Configuration APIs (ALE-BE-026 & ALE-BE-027)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userOwnerId = new Types.ObjectId('672b1234567890abcdef1111');
  const userDevId = new Types.ObjectId('672b1234567890abcdef3333');
  const userViewerId = new Types.ObjectId('672b1234567890abcdef4444');
  const userOtherOrgId = new Types.ObjectId('672b1234567890abcdef9999');

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const redirectUriId = new Types.ObjectId('672b1234567890abcdefdddd');
  const allowedOriginId = new Types.ObjectId('672b1234567890abcdefeeee');

  const mockApplication = {
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Client',
    slug: 'acme-web-client',
    clientId: 'alethia_app_123456789012345678901234',
    status: 'ACTIVE',
    authMethods: ['PASSWORD'],
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  const mockUser = (id: Types.ObjectId, email: string) => ({
    _id: id,
    email,
    username: email.split('@')[0],
    displayName: `Display ${email}`,
    status: 'ACTIVE',
  });

  const mockSession = (userId: Types.ObjectId) => ({
    sessionId: `ses_${userId.toString()}`,
    userId,
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 86400000),
    lastActiveAt: new Date(),
    save: vi.fn().mockResolvedValue(true),
  });

  const mockMembership = (userId: Types.ObjectId, targetOrgId: Types.ObjectId, role: string) => ({
    _id: new Types.ObjectId(),
    organizationId: targetOrgId,
    userId,
    role,
    createdAt: new Date(),
    updatedAt: new Date(),
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);
  });

  describe('ALE-BE-026: Redirect URI APIs', () => {
    describe('GET /api/v1/applications/:applicationId/redirect-uris', () => {
      it('should allow VIEWER to list redirect URIs', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userViewerId, orgId, 'VIEWER') as never,
        );

        const mockUris = [
          {
            _id: redirectUriId,
            applicationId: appId,
            uri: 'https://app.example.com/oauth/callback',
            createdAt: new Date(),
          },
        ];
        vi.spyOn(ApplicationRedirectUri, 'find').mockReturnValue({
          sort: vi.fn().mockResolvedValue(mockUris),
        } as never);

        const response = await request(app)
          .get(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userViewerId.toString()}`);

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('success');
        expect(response.body.data.redirectUris).toHaveLength(1);
        expect(response.body.data.redirectUris[0].uri).toBe('https://app.example.com/oauth/callback');
      });

      it('should reject non-organization member with 403 Forbidden', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOtherOrgId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOtherOrgId, 'other@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

        const response = await request(app)
          .get(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userOtherOrgId.toString()}`);

        expect(response.status).toBe(403);
      });
    });

    describe('POST /api/v1/applications/:applicationId/redirect-uris', () => {
      it('should reject VIEWER from adding redirect URI with 403', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userViewerId, orgId, 'VIEWER') as never,
        );

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userViewerId.toString()}`)
          .send({ uri: 'https://app.example.com/callback' });

        expect(response.status).toBe(403);
      });

      it('should reject invalid URI syntax (fragment)', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({ uri: 'https://app.example.com/callback#token=123' });

        expect(response.status).toBe(400);
        expect(response.body.error.code).toBe('VALIDATION_ERROR');
      });

      it('should allow DEVELOPER to add valid redirect URI and record audit event', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );
        vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null);

        const createdDoc = {
          _id: redirectUriId,
          applicationId: appId,
          uri: 'https://app.example.com/oauth/callback',
          createdAt: new Date(),
        };
        vi.spyOn(ApplicationRedirectUri, 'create').mockResolvedValue(createdDoc as never);

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({ uri: 'https://app.example.com/oauth/callback' });

        expect(response.status).toBe(201);
        expect(response.body.status).toBe('success');
        expect(response.body.data.redirectUri.uri).toBe('https://app.example.com/oauth/callback');
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'REDIRECT_URI_ADDED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });

      it('should reject duplicate redirect URI with 409 Conflict', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );
        vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
          _id: redirectUriId,
          uri: 'https://app.example.com/oauth/callback',
        } as never);

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/redirect-uris`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({ uri: 'https://app.example.com/oauth/callback' });

        expect(response.status).toBe(409);
        expect(response.body.error.code).toBe('REDIRECT_URI_CONFLICT');
      });
    });

    describe('DELETE /api/v1/applications/:applicationId/redirect-uris/:redirectUriId', () => {
      it('should allow DEVELOPER to delete redirect URI and record audit event', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );

        const existingDoc = {
          _id: redirectUriId,
          applicationId: appId,
          uri: 'https://app.example.com/oauth/callback',
        };
        vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(existingDoc as never);
        const deleteSpy = vi.spyOn(ApplicationRedirectUri, 'deleteOne').mockResolvedValue({} as never);

        const response = await request(app)
          .delete(`/api/v1/applications/${appId}/redirect-uris/${redirectUriId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`);

        expect(response.status).toBe(200);
        expect(deleteSpy).toHaveBeenCalledWith({ _id: redirectUriId });
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'REDIRECT_URI_REMOVED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });

      it('should return 404 if redirect URI belongs to another application', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );
        // Not found under this appId
        vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null);

        const response = await request(app)
          .delete(`/api/v1/applications/${appId}/redirect-uris/${redirectUriId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`);

        expect(response.status).toBe(404);
      });
    });
  });

  describe('ALE-BE-027: Allowed Origin APIs', () => {
    describe('GET /api/v1/applications/:applicationId/allowed-origins', () => {
      it('should allow VIEWER to list allowed origins', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userViewerId, orgId, 'VIEWER') as never,
        );

        const mockOrigins = [
          {
            _id: allowedOriginId,
            applicationId: appId,
            origin: 'https://app.example.com',
            createdAt: new Date(),
          },
        ];
        vi.spyOn(ApplicationAllowedOrigin, 'find').mockReturnValue({
          sort: vi.fn().mockResolvedValue(mockOrigins),
        } as never);

        const response = await request(app)
          .get(`/api/v1/applications/${appId}/allowed-origins`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userViewerId.toString()}`);

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('success');
        expect(response.body.data.allowedOrigins).toHaveLength(1);
        expect(response.body.data.allowedOrigins[0].origin).toBe('https://app.example.com');
      });
    });

    describe('POST /api/v1/applications/:applicationId/allowed-origins', () => {
      it('should reject origin containing a path with 400 Validation Error', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/allowed-origins`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({ origin: 'https://app.example.com/oauth/callback' });

        expect(response.status).toBe(400);
        expect(response.body.error.code).toBe('VALIDATION_ERROR');
      });

      it('should allow DEVELOPER to add valid origin and record audit event', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );
        vi.spyOn(ApplicationAllowedOrigin, 'findOne').mockResolvedValue(null);

        const createdDoc = {
          _id: allowedOriginId,
          applicationId: appId,
          origin: 'https://app.example.com',
          createdAt: new Date(),
        };
        vi.spyOn(ApplicationAllowedOrigin, 'create').mockResolvedValue(createdDoc as never);

        const response = await request(app)
          .post(`/api/v1/applications/${appId}/allowed-origins`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({ origin: 'https://app.example.com' });

        expect(response.status).toBe(201);
        expect(response.body.data.allowedOrigin.origin).toBe('https://app.example.com');
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'ALLOWED_ORIGIN_ADDED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });
    });

    describe('DELETE /api/v1/applications/:applicationId/allowed-origins/:originId', () => {
      it('should allow OWNER to delete allowed origin and record audit event', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userOwnerId, orgId, 'OWNER') as never,
        );

        const existingDoc = {
          _id: allowedOriginId,
          applicationId: appId,
          origin: 'https://app.example.com',
        };
        vi.spyOn(ApplicationAllowedOrigin, 'findOne').mockResolvedValue(existingDoc as never);
        const deleteSpy = vi.spyOn(ApplicationAllowedOrigin, 'deleteOne').mockResolvedValue({} as never);

        const response = await request(app)
          .delete(`/api/v1/applications/${appId}/allowed-origins/${allowedOriginId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userOwnerId.toString()}`);

        expect(response.status).toBe(200);
        expect(deleteSpy).toHaveBeenCalledWith({ _id: allowedOriginId });
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'ALLOWED_ORIGIN_REMOVED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });
    });
  });
});
