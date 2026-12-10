/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { OrganizationMember } from '../../src/modules/organizations/models';
import { Application } from '../../src/modules/applications/models';
import { AuditLog } from '../../src/modules/audit/models';
import { ApplicationProviderConfiguration, providerConfigService } from '../../src/modules/providers';
import { decrypt, encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 9: OAuth Provider Configuration (ALE-BE-031)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userDevId = new Types.ObjectId('672b1234567890abcdef3333');
  const userViewerId = new Types.ObjectId('672b1234567890abcdef4444');
  const userOtherOrgId = new Types.ObjectId('672b1234567890abcdef9999');

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');

  const mockApp = {
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Client',
    slug: 'acme-web-client',
    clientId: 'alethia_app_123456789012345678901234',
    status: 'ACTIVE',
    authMethods: ['PASSWORD', 'GOOGLE'],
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

  describe('PUT /api/v1/applications/:applicationId/providers/:provider', () => {
    it('should create new provider configuration and encrypt client secret at rest', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userDevId, orgId, 'DEVELOPER') as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(null);

      vi.spyOn(ApplicationProviderConfiguration.prototype, 'save').mockImplementation(async function (this: any) {
        // Assert that clientSecret was encrypted with AES-256-GCM format
        expect(this.encryptedClientSecret).toBeDefined();
        expect(this.encryptedClientSecret).not.toBe('my-super-secret-client-secret');
        const parts = this.encryptedClientSecret.split(':');
        expect(parts).toHaveLength(3); // iv:authTag:ciphertext

        // Decrypt to verify integrity
        const decrypted = decrypt(this.encryptedClientSecret);
        expect(decrypted).toBe('my-super-secret-client-secret');
        return this;
      });

      const auditSpy = vi.spyOn(AuditLog, 'create');

      const response = await request(app)
        .put(`/api/v1/applications/${appId.toString()}/providers/GOOGLE`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userDevId.toString()}`)
        .send({
          clientId: 'google-client-id-12345',
          clientSecret: 'my-super-secret-client-secret',
          scopes: ['openid', 'email', 'profile'],
          enabled: true,
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.provider.provider).toBe('GOOGLE');
      expect(response.body.data.provider.clientId).toBe('google-client-id-12345');
      expect(response.body.data.provider.configured).toBe(true);

      // CRITICAL SECURITY ASSERTION: Secret must NEVER be returned in response!
      expect(response.body.data.provider.clientSecret).toBeUndefined();
      expect(response.body.data.provider.encryptedClientSecret).toBeUndefined();

      // Audit event was created
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'PROVIDER_CONFIG_CREATED',
          applicationId: appId,
        }),
      );
    });

    it('should update existing provider configuration without requiring clientSecret', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userDevId, orgId, 'DEVELOPER') as any);

      const existingConfig = {
        _id: new Types.ObjectId(),
        applicationId: appId,
        provider: 'GOOGLE',
        clientId: 'google-client-id-12345',
        encryptedClientSecret: encrypt('original-secret'),
        scopes: ['openid'],
        enabled: true,
        createdAt: new Date(),
        updatedAt: new Date(),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(existingConfig as any);
      const auditSpy = vi.spyOn(AuditLog, 'create');

      const response = await request(app)
        .put(`/api/v1/applications/${appId.toString()}/providers/GOOGLE`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userDevId.toString()}`)
        .send({
          scopes: ['openid', 'email', 'profile', 'calendar.readonly'],
          enabled: false,
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(existingConfig.scopes).toEqual(['openid', 'email', 'profile', 'calendar.readonly']);
      expect(existingConfig.enabled).toBe(false);

      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'PROVIDER_CONFIG_UPDATED',
        }),
      );
    });

    it('should reject creation of new provider if clientSecret is missing', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userDevId, orgId, 'DEVELOPER') as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .put(`/api/v1/applications/${appId.toString()}/providers/GOOGLE`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userDevId.toString()}`)
        .send({
          clientId: 'google-client-id-12345',
          // clientSecret omitted
        });

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('Both clientId and clientSecret are required');
    });

    it('should reject update if user has VIEWER role with 403 Forbidden', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userViewerId, orgId, 'VIEWER') as any);

      const response = await request(app)
        .put(`/api/v1/applications/${appId.toString()}/providers/GOOGLE`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userViewerId.toString()}`)
        .send({
          clientId: 'google-client-id-12345',
          clientSecret: 'secret',
        });

      expect(response.status).toBe(403);
    });
  });

  describe('GET /api/v1/applications/:applicationId/providers', () => {
    it('should list configured providers without returning secrets', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userViewerId, orgId, 'VIEWER') as any);

      const mockConfigs = [
        {
          _id: new Types.ObjectId(),
          applicationId: appId,
          provider: 'GOOGLE',
          clientId: 'google-client-id-123',
          encryptedClientSecret: encrypt('google-secret'),
          scopes: ['openid', 'email'],
          enabled: true,
          createdAt: new Date(),
          updatedAt: new Date(),
        },
        {
          _id: new Types.ObjectId(),
          applicationId: appId,
          provider: 'GITHUB',
          clientId: 'github-client-id-456',
          encryptedClientSecret: encrypt('github-secret'),
          scopes: ['user:email'],
          enabled: true,
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      ];

      vi.spyOn(ApplicationProviderConfiguration, 'find').mockReturnValue({
        sort: vi.fn().mockResolvedValue(mockConfigs),
      } as any);

      const response = await request(app)
        .get(`/api/v1/applications/${appId.toString()}/providers`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userViewerId.toString()}`);

      expect(response.status).toBe(200);
      expect(response.body.data.providers).toHaveLength(2);
      expect(response.body.data.providers[0].provider).toBe('GOOGLE');
      expect(response.body.data.providers[0].configured).toBe(true);
      expect(response.body.data.providers[0].clientSecret).toBeUndefined();
      expect(response.body.data.providers[0].encryptedClientSecret).toBeUndefined();
    });

    it('should reject access from user in different organization (tenant isolation)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOtherOrgId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOtherOrgId, 'other@other.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null); // Not a member of orgId

      const response = await request(app)
        .get(`/api/v1/applications/${appId.toString()}/providers`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userOtherOrgId.toString()}`);

      expect(response.status).toBe(403);
    });
  });

  describe('DELETE /api/v1/applications/:applicationId/providers/:provider', () => {
    it('should delete provider configuration and emit audit log', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@acme.com') as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(mockMembership(userDevId, orgId, 'DEVELOPER') as any);

      const existingConfig = {
        _id: new Types.ObjectId(),
        applicationId: appId,
        provider: 'GOOGLE',
        clientId: 'google-client-id-123',
      };

      vi.spyOn(ApplicationProviderConfiguration, 'findOneAndDelete').mockResolvedValue(existingConfig as any);
      const auditSpy = vi.spyOn(AuditLog, 'create');

      const response = await request(app)
        .delete(`/api/v1/applications/${appId.toString()}/providers/GOOGLE`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Authorization', `Bearer ses_${userDevId.toString()}`);

      expect(response.status).toBe(200);
      expect(response.body.message).toContain('deleted successfully');
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'PROVIDER_CONFIG_DELETED',
          applicationId: appId,
        }),
      );
    });
  });

  describe('Internal Decryption (getDecryptedCredentials)', () => {
    it('should securely decrypt client secret for downstream oauth services', async () => {
      const plaintextSecret = 'top-secret-oauth-secret-key-999';
      const existingConfig = {
        applicationId: appId,
        provider: 'GOOGLE',
        clientId: 'google-client-id',
        encryptedClientSecret: encrypt(plaintextSecret),
        scopes: ['openid', 'email'],
        enabled: true,
      };

      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(existingConfig as any);

      const credentials = await providerConfigService.getDecryptedCredentials(appId, 'GOOGLE');
      expect(credentials.clientId).toBe('google-client-id');
      expect(credentials.clientSecret).toBe(plaintextSecret);
      expect(credentials.scopes).toEqual(['openid', 'email']);
      expect(credentials.enabled).toBe(true);
    });
  });
});
