/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import {
  Application,
  ApplicationAccess,
  ApplicationUser,
} from '../../src/modules/applications/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { AuditLog } from '../../src/modules/audit/models';
import { applicationAccessService } from '../../src/modules/applications/services/application-access.service';

describe('Application User Roles & Metadata Management', () => {
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const actorId = new Types.ObjectId('672b1234567890abcdef1111');
  const targetUserId = new Types.ObjectId('672b1234567890abcdef2222');

  const mockOrg = { _id: orgId, ownerId: actorId, status: 'ACTIVE' };
  const mockApp = { _id: appId, organizationId: orgId, status: 'ACTIVE' };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
      organizationId: orgId,
      userId: actorId,
      role: 'ADMIN',
      status: 'ACTIVE',
    } as any);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  it('assigns initial roles and metadata when provisioning application access', async () => {
    vi.spyOn(User, 'findById').mockResolvedValue({
      _id: targetUserId,
      email: 'member@acme.com',
      status: 'ACTIVE',
    } as any);
    vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
    const createdDoc = {
      _id: new Types.ObjectId(),
      applicationId: appId,
      organizationId: orgId,
      userId: targetUserId,
      status: 'ACTIVE',
      roles: ['editor', 'billing'],
      metadata: { department: 'engineering' },
    };
    const createSpy = vi
      .spyOn(ApplicationAccess, 'create')
      .mockResolvedValue(createdDoc as any);

    const result = await applicationAccessService.grantAccess(
      appId.toString(),
      targetUserId.toString(),
      {
        roles: ['editor', 'billing'],
        metadata: { department: 'engineering' },
      },
    );

    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        applicationId: appId,
        userId: targetUserId,
        roles: ['editor', 'billing'],
        metadata: { department: 'engineering' },
      }),
    );
    expect(result.roles).toEqual(['editor', 'billing']);
  });

  it('updates roles and merges metadata for an isolated ApplicationUser', async () => {
    const saveMock = vi.fn().mockResolvedValue(true);
    const appUserDoc = {
      _id: targetUserId,
      applicationId: appId,
      organizationId: orgId,
      email: 'isolated@acme.com',
      status: 'ACTIVE',
      roles: ['user'],
      metadata: { tier: 'free' },
      save: saveMock,
    };
    vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue(appUserDoc as any);

    const updated = await applicationAccessService.updateApplicationUser(
      appId.toString(),
      targetUserId.toString(),
      {
        roles: ['admin', 'viewer'],
        metadata: { team: 'platform' },
      },
    );

    expect(saveMock).toHaveBeenCalledTimes(1);
    expect(updated.roles).toEqual(['admin', 'viewer']);
    expect(updated.metadata).toEqual({ tier: 'free', team: 'platform' });
  });
});
