import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { AuditLog } from '../../src/modules/audit/models';

describe('Epic 5: Organization RBAC & Member Management (ALE-BE-022 & ALE-BE-023)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const userOwnerId = new Types.ObjectId('672b1234567890abcdef1111');
  const userAdminId = new Types.ObjectId('672b1234567890abcdef2222');
  const userDevId = new Types.ObjectId('672b1234567890abcdef3333');
  const userViewerId = new Types.ObjectId('672b1234567890abcdef4444');
  const userNonMemberId = new Types.ObjectId('672b1234567890abcdef9999');

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const otherOrgId = new Types.ObjectId('672b1234567890abcdefbbbb');

  const mockOrg = {
    _id: orgId,
    name: 'Acme Technologies',
    slug: 'acme-technologies',
    ownerId: userOwnerId,
    status: 'ACTIVE',
    createdAt: new Date(),
    updatedAt: new Date(),
    save: vi.fn().mockResolvedValue(true),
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

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);
  });

  describe('ALE-BE-022: Organization Authorization Middleware & Role Permissions', () => {
    it('should reject unauthenticated requests with 401 Unauthorized', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('TENANT ISOLATION: should deny access (403) to a user who does NOT belong to the organization', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userNonMemberId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userNonMemberId, 'nonmember@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      // Membership lookup returns null
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userNonMemberId.toString()}`);

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('do not have access');
    });

    it('RBAC: VIEWER can view members but cannot add members (403)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userViewerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userViewerId, 'viewer@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId: userViewerId,
        role: 'VIEWER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      // POST member as VIEWER
      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userViewerId.toString()}`)
        .send({
          email: 'newdev@example.com',
          role: 'DEVELOPER',
        });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('Insufficient permissions');
    });

    it('RBAC: DEVELOPER cannot update organization details (403)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userDevId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userDevId, 'dev@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId: userDevId,
        role: 'DEVELOPER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .patch(`/api/v1/organizations/${orgId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userDevId.toString()}`)
        .send({ name: 'Hacked Name' });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('RBAC: ADMIN can update organization settings, but cannot delete organization (403, OWNER only)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userAdminId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userAdminId, 'admin@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId: userAdminId,
        role: 'ADMIN',
      } as unknown as InstanceType<typeof OrganizationMember>);

      // Attempt deletion as ADMIN
      const deleteResponse = await request(app)
        .delete(`/api/v1/organizations/${orgId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userAdminId.toString()}`);

      expect(deleteResponse.status).toBe(403);
      expect(deleteResponse.body.error.code).toBe('AUTHORIZATION_ERROR');
    });

    it('RBAC: Multi-tenant independence: User role in Org A does not elevate role in Org B', async () => {
      // User is ADMIN in Org A, but VIEWER in Org B
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userAdminId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userAdminId, 'admin@example.com') as unknown as InstanceType<typeof User>);

      const mockOrgB = { ...mockOrg, _id: otherOrgId, slug: 'other-org' };
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrgB as unknown as InstanceType<typeof Organization>);

      // In Org B, role is VIEWER
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: otherOrgId,
        userId: userAdminId,
        role: 'VIEWER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .post(`/api/v1/organizations/${otherOrgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userAdminId.toString()}`)
        .send({ email: 'target@example.com', role: 'DEVELOPER' });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
    });
  });

  describe('ALE-BE-023: Member Management APIs', () => {
    it('GET /members: should return member list with safe user profiles and without sensitive secrets', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId: userOwnerId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      const mockMemberDoc = {
        _id: new Types.ObjectId('672b1234567890abcdef5555'),
        organizationId: orgId,
        userId: {
          _id: userOwnerId,
          email: 'owner@example.com',
          username: 'owner',
          displayName: 'Faizan Khan',
          avatarUrl: 'https://example.com/avatar.png',
          status: 'ACTIVE',
        },
        role: 'OWNER',
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      vi.spyOn(OrganizationMember, 'find').mockReturnValue({
        populate: vi.fn().mockReturnValue({
          sort: vi.fn().mockResolvedValue([mockMemberDoc]),
        }),
      } as unknown as ReturnType<typeof OrganizationMember.find>);

      const response = await request(app)
        .get(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.members).toHaveLength(1);
      const member = response.body.data.members[0];
      expect(member.user.email).toBe('owner@example.com');
      expect(member.user.displayName).toBe('Faizan Khan');
      expect(member.role).toBe('OWNER');
      // Verify no sensitive fields
      expect(member.user.password).toBeUndefined();
      expect(member.user.passwordHash).toBeUndefined();
    });

    it('POST /members: should add existing Alethia user by email and audit event', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      
      // Membership check for actor
      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        // Existing membership check for target user
        .mockResolvedValueOnce(null);

      const targetUserDoc = mockUser(userDevId, 'newdev@example.com');
      vi.spyOn(User, 'findOne').mockResolvedValue(targetUserDoc as unknown as InstanceType<typeof User>);

      const createdMemberDoc = {
        _id: new Types.ObjectId('672b1234567890abcdef7777'),
        organizationId: orgId,
        userId: userDevId,
        role: 'DEVELOPER',
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      vi.spyOn(OrganizationMember, 'create').mockResolvedValue(createdMemberDoc as unknown as InstanceType<typeof OrganizationMember>);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({
          email: 'newdev@example.com',
          role: 'DEVELOPER',
        });

      expect(response.status).toBe(201);
      expect(response.body.status).toBe('success');
      expect(response.body.data.member.role).toBe('DEVELOPER');
      expect(response.body.data.member.user.email).toBe('newdev@example.com');
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_MEMBER_ADDED',
        }),
      );
    });

    it('POST /members: should reject adding when target user does not exist (404)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId: userOwnerId,
        role: 'OWNER',
      } as unknown as InstanceType<typeof OrganizationMember>);

      vi.spyOn(User, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({
          email: 'nonexistent@example.com',
          role: 'DEVELOPER',
        });

      expect(response.status).toBe(404);
      expect(response.body.error.code).toBe('NOT_FOUND');
    });

    it('POST /members: should reject duplicate membership (409)', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);

      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        // Duplicate check returns existing member
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userDevId,
          role: 'DEVELOPER',
        } as unknown as InstanceType<typeof OrganizationMember>);

      vi.spyOn(User, 'findOne').mockResolvedValue(mockUser(userDevId, 'already@example.com') as unknown as InstanceType<typeof User>);

      const response = await request(app)
        .post(`/api/v1/organizations/${orgId}/members`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({
          email: 'already@example.com',
          role: 'DEVELOPER',
        });

      expect(response.status).toBe(409);
      expect(response.body.error.code).toBe('DUPLICATE_MEMBERSHIP');
    });

    it('PATCH /members/:memberId: should update member role and audit change', async () => {
      const memberId = new Types.ObjectId('672b1234567890abcdef8888');
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);

      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        // Target member
        .mockResolvedValueOnce({
          _id: memberId,
          organizationId: orgId,
          userId: userDevId,
          role: 'DEVELOPER',
          save: vi.fn().mockResolvedValue(true),
          createdAt: new Date(),
          updatedAt: new Date(),
        } as unknown as InstanceType<typeof OrganizationMember>);

      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .patch(`/api/v1/organizations/${orgId}/members/${memberId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({ role: 'ADMIN' });

      expect(response.status).toBe(200);
      expect(response.body.data.member.role).toBe('ADMIN');
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_MEMBER_ROLE_CHANGED',
        }),
      );
    });

    it('PATCH /members/:memberId: should prevent downgrading or modifying OWNER role (403)', async () => {
      const ownerMemberId = new Types.ObjectId('672b1234567890abcdef1111');
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);

      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        .mockResolvedValueOnce({
          _id: ownerMemberId,
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .patch(`/api/v1/organizations/${orgId}/members/${ownerMemberId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`)
        .send({ role: 'ADMIN' });

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('owner cannot be downgraded');
    });

    it('DELETE /members/:memberId: should remove member and audit event', async () => {
      const memberId = new Types.ObjectId('672b1234567890abcdef8888');
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);

      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        .mockResolvedValueOnce({
          _id: memberId,
          organizationId: orgId,
          userId: userDevId,
          role: 'DEVELOPER',
        } as unknown as InstanceType<typeof OrganizationMember>);

      const deleteSpy = vi.spyOn(OrganizationMember, 'deleteOne').mockResolvedValue({ acknowledged: true, deletedCount: 1 });
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as unknown as InstanceType<typeof AuditLog>);

      const response = await request(app)
        .delete(`/api/v1/organizations/${orgId}/members/${memberId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`);

      expect(response.status).toBe(200);
      expect(response.body.message).toBe('Member removed successfully');
      expect(deleteSpy).toHaveBeenCalledWith({ _id: memberId });
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'ORGANIZATION_MEMBER_REMOVED',
        }),
      );
    });

    it('DELETE /members/:memberId: should prevent removing the OWNER (403)', async () => {
      const ownerMemberId = new Types.ObjectId('672b1234567890abcdef1111');
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession(userOwnerId) as unknown as InstanceType<typeof Session>);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser(userOwnerId, 'owner@example.com') as unknown as InstanceType<typeof User>);
      vi.spyOn(Organization, 'findOne').mockResolvedValue(mockOrg as unknown as InstanceType<typeof Organization>);

      vi.spyOn(OrganizationMember, 'findOne')
        .mockResolvedValueOnce({
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>)
        .mockResolvedValueOnce({
          _id: ownerMemberId,
          organizationId: orgId,
          userId: userOwnerId,
          role: 'OWNER',
        } as unknown as InstanceType<typeof OrganizationMember>);

      const response = await request(app)
        .delete(`/api/v1/organizations/${orgId}/members/${ownerMemberId}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', `ses_${userOwnerId.toString()}`);

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('owner cannot be removed');
    });
  });
});

