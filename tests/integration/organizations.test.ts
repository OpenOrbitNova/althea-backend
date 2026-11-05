import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 4: Organization Management (ALE-BE-020 & ALE-BE-021)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userAId = new Types.ObjectId('672b1234567890abcdef1234');
  const userBId = new Types.ObjectId('672b1234567890abcdef5678');
  const orgAId = new Types.ObjectId('672b1234567890abcdef9999');

  const mockUserA = {
    _id: userAId,
    email: 'userA@example.com',
    status: 'ACTIVE',
  };

  const mockSession = {
    sessionId: 'ses_active_userA',
    userId: userAId,
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 86400000),
    lastActiveAt: new Date(),
    save: vi.fn().mockResolvedValue(true),
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

    // Default session mock
    vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as unknown as InstanceType<typeof Session>);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUserA as unknown as InstanceType<typeof User>);
  });

  describe('ALE-BE-020: Create Organization (POST /api/v1/organizations)', () => {
    it('should reject unauthenticated request with 401', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .post('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({ name: 'Acme Corp' });

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('should validate organization name requirement', async () => {
      const response = await request(app)
        .post('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({ name: ' ' });

      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
    });

    it('should successfully create organization and assign creator as OWNER atomically', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue(null);

      const createdOrgDoc = {
        _id: orgAId,
        name: 'Acme Technologies',
        slug: 'acme-technologies',
        description: 'Tech workspace',
        ownerId: userAId,
        status: 'ACTIVE',
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const createOrgSpy = vi
        .spyOn(Organization, 'create')
        .mockResolvedValue(createdOrgDoc as unknown as InstanceType<typeof Organization>);

      const createMemberSpy = vi.spyOn(OrganizationMember, 'create').mockResolvedValue({
        _id: new Types.ObjectId(),
        organizationId: orgAId,
        userId: userAId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .post('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({
          name: 'Acme Technologies',
          description: 'Tech workspace',
          // Client attempts to spoof ownerId, should be ignored/rejected
          ownerId: userBId.toString(),
        });

      // Verification: ownerId was set from session userAId, not the body's ownerId
      expect(response.status).toBe(201);
      expect(response.body.status).toBe('success');
      expect(response.body.data.organization.name).toBe('Acme Technologies');
      expect(response.body.data.organization.slug).toBe('acme-technologies');
      expect(response.body.data.organization.ownerId).toBe(userAId.toString());
      expect(response.body.data.role).toBe('OWNER');

      expect(createOrgSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Acme Technologies',
          slug: 'acme-technologies',
          ownerId: userAId,
        }),
      );

      expect(createMemberSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          organizationId: orgAId,
          userId: userAId,
          role: 'OWNER',
        }),
      );

      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_CREATED',
        }),
      );
    });

    it('should return 409 Conflict if organization slug already exists', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue({
        _id: orgAId,
        slug: 'existing-slug',
      } as unknown as InstanceType<typeof Organization>);

      const response = await request(app)
        .post('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({
          name: 'Existing Org',
          slug: 'existing-slug',
        });

      expect(response.status).toBe(409);
      expect(response.body.error.code).toBe('ORGANIZATION_SLUG_CONFLICT');
    });

    it('should roll back organization creation if member creation fails', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue(null);

      const createdOrgDoc = {
        _id: orgAId,
        name: 'Fail Corp',
        slug: 'fail-corp',
        ownerId: userAId,
      };

      vi.spyOn(Organization, 'create').mockResolvedValue(createdOrgDoc as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'create').mockRejectedValue(new Error('Database write failure'));
      const deleteOrgSpy = vi.spyOn(Organization, 'deleteOne').mockResolvedValue({ acknowledged: true, deletedCount: 1 });

      const response = await request(app)
        .post('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({
          name: 'Fail Corp',
        });

      expect(response.status).toBe(500);
      expect(deleteOrgSpy).toHaveBeenCalledWith({ _id: orgAId });
    });
  });

  describe('ALE-BE-021: Organization CRUD & Tenant Isolation', () => {
    it('should list only organizations the authenticated user belongs to', async () => {
      const mockMemberships = [
        {
          organizationId: orgAId,
          userId: userAId,
          role: 'OWNER',
        },
      ];

      const mockOrgs = [
        {
          _id: orgAId,
          name: 'Acme Technologies',
          slug: 'acme-technologies',
          description: 'Tech workspace',
          ownerId: userAId,
          status: 'ACTIVE',
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      ];

      vi.spyOn(OrganizationMember, 'find').mockResolvedValue(mockMemberships as unknown as InstanceType<typeof OrganizationMember>[]);
      vi.spyOn(Organization, 'find').mockReturnValue({
        sort: vi.fn().mockResolvedValue(mockOrgs),
      } as unknown as ReturnType<typeof Organization.find>);

      const response = await request(app)
        .get('/api/v1/organizations')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.organizations).toHaveLength(1);
      expect(response.body.data.organizations[0].organization.name).toBe('Acme Technologies');
      expect(response.body.data.organizations[0].role).toBe('OWNER');
    });

    it('should retrieve single organization by slug when user is an authorized member', async () => {
      const mockOrg = {
        _id: orgAId,
        name: 'Acme Technologies',
        slug: 'acme-technologies',
        ownerId: userAId,
        status: 'ACTIVE',
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgAId,
        userId: userAId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .get('/api/v1/organizations/acme-technologies')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA');

      expect(response.status).toBe(200);
      expect(response.body.data.organization.slug).toBe('acme-technologies');
      expect(response.body.data.role).toBe('OWNER');
    });

    it('TENANT ISOLATION: should reject retrieval with 403 Forbidden when user is NOT a member', async () => {
      const otherOrg = {
        _id: new Types.ObjectId('672b1234567890abcdef8888'),
        name: 'Other Tenant Org',
        slug: 'other-tenant-org',
        ownerId: userBId,
        status: 'ACTIVE',
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(otherOrg as unknown as InstanceType<typeof Organization>);
      // UserA is NOT a member of otherOrg
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/api/v1/organizations/other-tenant-org')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA');

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('do not have access');
    });

    it('should allow OWNER to update organization name and description', async () => {
      const mockOrg = {
        _id: orgAId,
        name: 'Old Name',
        slug: 'old-slug',
        description: 'Old desc',
        ownerId: userAId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgAId,
        userId: userAId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .patch('/api/v1/organizations/old-slug')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({
          name: 'Updated Name',
          description: 'Updated desc',
        });

      expect(response.status).toBe(200);
      expect(mockOrg.name).toBe('Updated Name');
      expect(mockOrg.description).toBe('Updated desc');
      expect(mockOrg.save).toHaveBeenCalled();
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_UPDATED',
        }),
      );
    });

    it('should prevent non-owners/non-admins from updating organization', async () => {
      const mockOrg = {
        _id: orgAId,
        name: 'Protected Org',
        slug: 'protected-org',
        ownerId: userBId,
        status: 'ACTIVE',
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      // UserA is only a VIEWER
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgAId,
        userId: userAId,
        role: 'VIEWER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .patch('/api/v1/organizations/protected-org')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA')
        .send({
          name: 'Hacked Name',
        });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('should allow OWNER to deactivate organization', async () => {
      const mockOrg = {
        _id: orgAId,
        name: 'Deactivate Me',
        slug: 'deactivate-me',
        ownerId: userAId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgAId,
        userId: userAId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .delete('/api/v1/organizations/deactivate-me')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA');

      expect(response.status).toBe(200);
      expect(mockOrg.status).toBe('DEACTIVATED');
      expect(mockOrg.save).toHaveBeenCalled();
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_DELETED',
        }),
      );
    });

    it('should reject deactivation when user is not the OWNER', async () => {
      const mockOrg = {
        _id: orgAId,
        name: 'Deactivate Me',
        slug: 'deactivate-me',
        ownerId: userBId,
        status: 'ACTIVE',
      };

      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgAId,
        userId: userAId,
        role: 'ADMIN',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .delete('/api/v1/organizations/deactivate-me')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_userA');

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('Only the organization owner');
    });
  });
});
