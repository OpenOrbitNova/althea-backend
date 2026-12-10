/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Session } from '../../src/modules/sessions/models';
import { User } from '../../src/modules/identity/models';
import {
  Application,
  ApplicationAccess,
  ApplicationUser,
} from '../../src/modules/applications/models';
import { ApplicationSession } from '../../src/modules/sessions/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';

describe('Epic 23: Application User Discovery Integration Tests (ALE-BE-062)', () => {
  const app = createApp();

  const adminUserId = new Types.ObjectId('672b1234567890abcdef1111');
  const nonMemberUserId = new Types.ObjectId('672b1234567890abcdef2222');
  const targetUserId = new Types.ObjectId('672b1234567890abcdef3333');
  const orgAId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appAId = new Types.ObjectId('672b1234567890abcdefcccc');
  const sessionId = 'ses_app_users_admin_session';

  const validUrc = '00000000-0000-4000-8000-000000000001';
  const validTimestamp = Date.now().toString();

  const mockAdminSession = {
    sessionId,
    userId: adminUserId,
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 86400000),
    lastActiveAt: new Date(),
  };

  const mockAdminUser = {
    _id: adminUserId,
    id: adminUserId.toString(),
    email: 'admin@acme.com',
    status: 'ACTIVE',
  };

  const mockOrgA = {
    _id: orgAId,
    name: 'Acme Corp',
    ownerId: adminUserId,
    status: 'ACTIVE',
  };

  const mockAppA = {
    _id: appAId,
    name: 'Acme Storefront',
    organizationId: orgAId,
    status: 'ACTIVE',
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);

    vi.spyOn(Session, 'findOne').mockResolvedValue(mockAdminSession as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockAdminUser as any);
    vi.spyOn(ApplicationSession, 'aggregate').mockResolvedValue([] as any);
    vi.spyOn(ApplicationUser, 'countDocuments').mockResolvedValue(0);
  });

  it('should reject unauthenticated caller with 401', async () => {
    const response = await request(app)
      .get(`/api/v1/applications/${appAId.toString()}/users`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp);

    expect(response.status).toBe(401);
  });

  it('should return 404 if application does not exist', async () => {
    vi.spyOn(Application, 'findById').mockResolvedValue(null);

    const response = await request(app)
      .get(`/api/v1/applications/${appAId.toString()}/users`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(404);
  });

  it('should enforce Multi-Tenant Isolation: reject caller from different organization with 403', async () => {
    vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrgA as any);

    // Caller is not owner and not member
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

    // Mock session and user for non-member
    vi.spyOn(Session, 'findOne').mockResolvedValue({
      ...mockAdminSession,
      userId: nonMemberUserId,
    } as any);
    vi.spyOn(User, 'findById').mockResolvedValue({
      _id: nonMemberUserId,
      id: nonMemberUserId.toString(),
      email: 'nonmember@other.com',
      status: 'ACTIVE',
    } as any);

    const response = await request(app)
      .get(`/api/v1/applications/${appAId.toString()}/users`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(403);
    expect(response.body.error.message).toContain('Admin or Owner privileges required');
  });

  it('should return application users with safe fields, pagination, and session counts for authorized admin', async () => {
    vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrgA as any);
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
      role: 'ADMIN',
      status: 'ACTIVE',
    } as any);

    const mockAccessDocs = [
      {
        _id: new Types.ObjectId(),
        applicationId: appAId,
        userId: {
          _id: targetUserId,
          email: 'alice@example.com',
          displayName: 'Alice Wonderland',
          status: 'ACTIVE',
        },
        status: 'ACTIVE',
        roles: ['user'],
        createdAt: new Date('2026-09-01T10:00:00Z'),
        updatedAt: new Date('2026-11-06T12:30:00Z'),
      },
    ];

    vi.spyOn(ApplicationAccess, 'find').mockReturnValue({
      populate: vi.fn().mockReturnValue({
        skip: vi.fn().mockReturnValue({
          limit: vi.fn().mockReturnValue({
            sort: vi.fn().mockResolvedValue(mockAccessDocs),
          }),
        }),
      }),
    } as any);

    vi.spyOn(ApplicationAccess, 'countDocuments').mockResolvedValue(1);

    const response = await request(app)
      .get(`/api/v1/applications/${appAId.toString()}/users?page=1&limit=25`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', sessionId);

    expect(response.status).toBe(200);
    expect(response.body.status).toBe('success');
    expect(response.body.data).toHaveLength(1);

    const user = response.body.data[0];
    expect(user.userId).toBe(targetUserId.toString());
    expect(user.email).toBe('alice@example.com');
    expect(user.displayName).toBe('Alice Wonderland');
    expect(user.status).toBe('ACTIVE');
    expect(user.firstLoginAt).toBe('2026-09-01T10:00:00.000Z');
    expect(user.lastLoginAt).toBe('2026-11-06T12:30:00.000Z');
    expect(user.activeSessionCount).toBeDefined();

    // Verify sensitive data is NEVER returned
    expect(user).not.toHaveProperty('passwordHash');
    expect(user).not.toHaveProperty('accessToken');
    expect(user).not.toHaveProperty('refreshToken');

    expect(response.body.pagination).toEqual({
      page: 1,
      limit: 25,
      total: 1,
      totalPages: 1,
    });
  });
});
