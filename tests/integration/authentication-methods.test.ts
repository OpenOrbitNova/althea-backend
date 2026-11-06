import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { OrganizationMember } from '../../src/modules/organizations/models';
import { Application } from '../../src/modules/applications/models';
import { AuditLog } from '../../src/modules/audit/models';
import { ApplicationProviderConfiguration } from '../../src/modules/providers/models';
import { providerAvailabilityService } from '../../src/modules/applications/services/provider-availability.service';

describe('Epic 8: Application Authentication Methods (ALE-BE-028)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userDevId = new Types.ObjectId('672b1234567890abcdef3333');
  const userViewerId = new Types.ObjectId('672b1234567890abcdef4444');
  const userOtherOrgId = new Types.ObjectId('672b1234567890abcdef9999');

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');

  const mockApplication = (authMethods: ('PASSWORD' | 'GOOGLE' | 'GITHUB')[] = ['PASSWORD']) => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Client',
    slug: 'acme-web-client',
    clientId: 'alethia_app_123456789012345678901234',
    status: 'ACTIVE',
    authMethods,
    createdAt: new Date(),
    updatedAt: new Date(),
    save: vi.fn().mockResolvedValue(true),
  });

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
    vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(null as never);
  });

  afterEach(() => {
    delete process.env.GOOGLE_CLIENT_ID;
    delete process.env.GOOGLE_CLIENT_SECRET;
    delete process.env.GITHUB_CLIENT_ID;
    delete process.env.GITHUB_CLIENT_SECRET;
  });

  describe('GET /api/v1/applications/:applicationId/authentication', () => {
    it('should reject unauthenticated request with 401', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
    });

    it('should reject cross-tenant access with 403 Forbidden', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOtherOrgId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOtherOrgId, 'other@example.com') as never);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOtherOrgId.toString()}`);

      expect(response.status).toBe(403);
    });

    it('should allow VIEWER to view configuration and report configured/enabled statuses accurately', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication(['PASSWORD', 'GOOGLE']) as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userViewerId, orgId, 'VIEWER') as never,
      );

      // Simulate Google configured, GitHub not configured
      vi.spyOn(providerAvailabilityService, 'isConfigured').mockImplementation((provider) => {
        if (provider === 'PASSWORD') return true;
        if (provider === 'GOOGLE') return true;
        return false;
      });

      const response = await request(app)
        .get(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userViewerId.toString()}`);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.applicationId).toBe(appId.toString());

      const methods = response.body.data.methods;
      expect(methods.password.enabled).toBe(true);
      expect(methods.password.configured).toBe(true);
      expect(methods.password.available).toBe(true);

      expect(methods.google.enabled).toBe(true);
      expect(methods.google.configured).toBe(true);
      expect(methods.google.available).toBe(true);

      expect(methods.github.enabled).toBe(false);
      expect(methods.github.configured).toBe(false);
      expect(methods.github.available).toBe(false);
    });
  });

  describe('PATCH /api/v1/applications/:applicationId/authentication', () => {
    it('should reject VIEWER from modifying configuration with 403 Forbidden', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as never);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication() as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userViewerId, orgId, 'VIEWER') as never,
      );

      const response = await request(app)
        .patch(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userViewerId.toString()}`)
        .send({ google: true });

      expect(response.status).toBe(403);
    });

    it('should reject disabling all authentication methods (Rule 1)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication(['PASSWORD']) as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userDevId, orgId, 'DEVELOPER') as never,
      );

      const response = await request(app)
        .patch(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userDevId.toString()}`)
        .send({ password: false });

      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
      expect(response.body.error.message).toContain('at least one active authentication method');
    });

    it('should reject enabling unconfigured provider (Rule 2)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApplication(['PASSWORD']) as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userDevId, orgId, 'DEVELOPER') as never,
      );

      // GitHub is not configured
      vi.spyOn(providerAvailabilityService, 'isConfigured').mockReturnValue(false);

      const response = await request(app)
        .patch(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userDevId.toString()}`)
        .send({ github: true });

      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
      expect(response.body.error.message).toContain('GitHub provider is not configured');
    });

    it('should allow DEVELOPER to enable a configured provider and record audit event', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as never);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as never);
      const appDoc = mockApplication(['PASSWORD']);
      vi.spyOn(Application, 'findById').mockResolvedValue(appDoc as never);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(
        mockMembership(userDevId, orgId, 'DEVELOPER') as never,
      );

      // Google is configured
      vi.spyOn(providerAvailabilityService, 'isConfigured').mockImplementation((provider) => {
        return provider === 'PASSWORD' || provider === 'GOOGLE';
      });

      const response = await request(app)
        .patch(`/api/v1/applications/${appId}/authentication`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userDevId.toString()}`)
        .send({ google: true });

      expect(response.status).toBe(200);
      expect(appDoc.save).toHaveBeenCalled();
      expect(appDoc.authMethods).toContain('GOOGLE');
      expect(appDoc.authMethods).toContain('PASSWORD');

      expect(AuditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'APPLICATION_AUTH_CONFIG_UPDATED',
          applicationId: appId,
          status: 'SUCCESS',
        }),
      );
    });
  });
});
