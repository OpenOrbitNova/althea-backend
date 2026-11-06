import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { Application } from '../../src/modules/applications/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 6: Application Management (ALE-BE-024 & ALE-BE-025)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userOwnerId = new Types.ObjectId('672b1234567890abcdef1111');
  const userAdminId = new Types.ObjectId('672b1234567890abcdef2222');
  const userDevId = new Types.ObjectId('672b1234567890abcdef3333');
  const userViewerId = new Types.ObjectId('672b1234567890abcdef4444');
  const userOtherOrgId = new Types.ObjectId('672b1234567890abcdef9999');

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');

  const mockOrg = {
    _id: orgId,
    name: 'Acme Technologies',
    slug: 'acme-technologies',
    ownerId: userOwnerId,
    status: 'ACTIVE',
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

  const mockApplication = (status: 'ACTIVE' | 'DEACTIVATED' = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Client',
    slug: 'acme-web-client',
    description: 'Main production web application',
    clientId: 'alethia_app_123456789012345678901234',
    clientSecretHash: '$argon2id$v=19$m=65536,t=3,p=4$somehashedsecret',
    status,
    authMethods: ['PASSWORD', 'GOOGLE'],
    createdAt: new Date(),
    updatedAt: new Date(),
    save: vi.fn().mockResolvedValue(true),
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

  describe('ALE-BE-024: Application Creation', () => {
    it('should reject unauthenticated request with 401', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/applications`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({ name: 'Acme Portal' });

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('should reject user with VIEWER role with 403 Forbidden', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userViewerId, orgId, 'VIEWER') as never,
      );

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/applications`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userViewerId.toString()}`)
        .send({ name: 'Acme Portal' });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('should reject invalid payload (name too short)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as never);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userOwnerId, orgId, 'OWNER') as never,
      );

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/applications`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({ name: 'a' });

      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
    });

    it('should successfully create application and return plaintext secret strictly once', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as never);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userOwnerId, orgId, 'OWNER') as never,
      );
      vi.spyOn(Application, 'findOne').mockResolvedValue(null); // No slug conflict

      const createdAppDoc = {
        _id: appId,
        organizationId: orgId,
        name: 'Acme Portal',
        slug: 'acme-portal',
        description: 'Developer dashboard application',
        clientId: 'alethia_app_generated123456789012',
        clientSecretHash: '$argon2id$v=19$m=65536,t=3,p=4$somehash',
        status: 'ACTIVE',
        authMethods: ['PASSWORD', 'GITHUB'],
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      vi.spyOn(Application, 'create').mockResolvedValue(createdAppDoc as never);

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/applications`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({
          name: 'Acme Portal',
          description: 'Developer dashboard application',
          authMethods: ['PASSWORD', 'GITHUB'],
        });

      expect(response.status).toBe(201);
      expect(response.body.status).toBe('success');
      expect(response.body.data.application).toBeDefined();
      expect(response.body.data.application.name).toBe('Acme Portal');
      expect(response.body.data.application.slug).toBe('acme-portal');
      expect(response.body.data.application.clientId).toBe(createdAppDoc.clientId);
      // Secrets must never be in the application object
      expect(response.body.data.application.clientSecretHash).toBeUndefined();
      expect(response.body.data.application.clientSecret).toBeUndefined();

      // Plaintext credentials returned strictly in credentials block
      expect(response.body.data.credentials).toBeDefined();
      expect(response.body.data.credentials.clientId).toBe(response.body.data.application.clientId);
      expect(response.body.data.credentials.clientSecret).toMatch(/^alethia_sec_/);

      // Audit event
      expect(AuditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'APPLICATION_CREATED',
          organizationId: orgId,
          applicationId: appId,
          status: 'SUCCESS',
        }),
      );
    });
  });

  describe('ALE-BE-025: Application CRUD & Tenant Isolation', () => {
    describe('GET /api/v1/organizations/:organizationId/applications', () => {
      it('should allow VIEWER to list applications', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
        vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userViewerId, orgId, 'VIEWER') as never,
        );

        const apps = [mockApplication()];
        vi.spyOn(Application, 'find').mockReturnValue({
          sort: vi.fn().mockResolvedValue(apps),
        } as never);

        const response = await request(app)
          .get(`/api/v1/organizations/${orgId}/applications`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userViewerId.toString()}`);

        expect(response.status).toBe(200);
        expect(response.body.data.applications).toHaveLength(1);
        expect(response.body.data.applications[0].name).toBe('Acme Web Client');
        expect(response.body.data.applications[0].clientSecretHash).toBeUndefined();
      });

      it('should reject non-organization member with 403', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOtherOrgId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOtherOrgId, 'other@example.com') as never);
        vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

        const response = await request(app)
          .get(`/api/v1/organizations/${orgId}/applications`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userOtherOrgId.toString()}`);

        expect(response.status).toBe(403);
      });
    });

    describe('GET /api/v1/applications/:applicationId', () => {
      it('should return application details for member with application:view', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );

        const response = await request(app)
          .get(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`);

        expect(response.status).toBe(200);
        expect(response.body.data.application.name).toBe('Acme Web Client');
        expect(response.body.data.application.clientSecretHash).toBeUndefined();
      });

      it('should reject cross-tenant access with 403 Forbidden', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOtherOrgId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOtherOrgId, 'other@example.com') as never);
        // App belongs to orgId, but user is not in orgId
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

        const response = await request(app)
          .get(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userOtherOrgId.toString()}`);

        expect(response.status).toBe(403);
        expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      });

      it('should return 404 if application not found', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(null);

        const response = await request(app)
          .get(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`);

        expect(response.status).toBe(404);
      });
    });

    describe('PATCH /api/v1/applications/:applicationId', () => {
      it('should reject update of immutable fields (clientId, clientSecretHash, etc)', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userAdminId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userAdminId, 'admin@example.com') as never);

        const response = await request(app)
          .patch(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userAdminId.toString()}`)
          .send({ clientId: 'malicious_client_id_override' });

        expect(response.status).toBe(400);
        expect(response.body.error.code).toBe('VALIDATION_ERROR');
      });

      it('should reject VIEWER from updating application with 403', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userViewerId, orgId, 'VIEWER') as never,
        );

        const response = await request(app)
          .patch(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userViewerId.toString()}`)
          .send({ name: 'Updated App Name' });

        expect(response.status).toBe(403);
      });

      it('should allow DEVELOPER with application:manage to update mutable fields', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        const appDoc = mockApplication();
        vi.spyOn(Application, 'findById').mockResolvedValue(appDoc as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );

        const response = await request(app)
          .patch(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`)
          .send({
            name: 'Updated App Name',
            description: 'Updated description',
            authMethods: ['PASSWORD', 'GITHUB'],
          });

        expect(response.status).toBe(200);
        expect(appDoc.save).toHaveBeenCalled();
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'APPLICATION_UPDATED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });
    });

    describe('DELETE /api/v1/applications/:applicationId', () => {
      it('should reject DEVELOPER from deleting application with 403 (OWNER/ADMIN only)', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
        vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userDevId, orgId, 'DEVELOPER') as never,
        );

        const response = await request(app)
          .delete(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userDevId.toString()}`);

        expect(response.status).toBe(403);
      });

      it('should allow ADMIN to soft-deactivate application and log audit', async () => {
        vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userAdminId) as never);
        vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userAdminId, 'admin@example.com') as never);
        const appDoc = mockApplication();
        vi.spyOn(Application, 'findById').mockResolvedValue(appDoc as never);
        vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
          mockMembership(userAdminId, orgId, 'ADMIN') as never,
        );

        const response = await request(app)
          .delete(`/api/v1/applications/${appId}`)
          .set('urc', validUrc)
          .set('unique-reference-code', validUrc)
          .set('clientTimestamp', validTimestamp)
          .set('x-session-id', `ses_${userAdminId.toString()}`);

        expect(response.status).toBe(200);
        expect(appDoc.status).toBe('DEACTIVATED');
        expect(appDoc.save).toHaveBeenCalled();
        expect(AuditLog.create).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: 'APPLICATION_DELETED',
            applicationId: appId,
            status: 'SUCCESS',
          }),
        );
      });
    });
  });
});
