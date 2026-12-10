/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import {
  ApplicationAccess,
  ApplicationUser,
} from '../../src/modules/applications/models';
import { applicationAccessService } from '../../src/modules/applications/services/application-access.service';
import { tokenService } from '../../src/modules/tokens/services/token.service';
import { authorizationCodeService } from '../../src/modules/oauth/services/authorization-code.service';
import { AuthorizationCode } from '../../src/modules/oauth/models/authorization-code.model';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { InvalidGrantError, NotFoundError } from '../../src/shared/errors';
import { AuditLog } from '../../src/modules/audit/models';

describe('Wildcard Epic: Cross-Tenant & Cross-Application Isolation (WILD-023)', () => {
  const orgAId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const orgBId = new Types.ObjectId('672b1234567890abcdefbbbb');
  const appAId = new Types.ObjectId('672b1234567890abcdefa111');
  const appBId = new Types.ObjectId('672b1234567890abcdefb222');
  const userAId = new Types.ObjectId('672b1234567890abcdef1111');

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue(null);
  });

  /**
   * Scenario 3 & 4: Application A cannot list or access Application B users or resources.
   * Access to App A does not grant access to App B.
   */
  it('Scenario 3 & 4: Application access is isolated: App A cannot read App B users even with knowledge of userId', async () => {
    // Mock user having access to App A but not App B
    vi.spyOn(ApplicationAccess, 'findOne').mockImplementation((query: any) => {
      if (query.applicationId?.equals(appAId) && query.userId?.equals(userAId)) {
        return {
          _id: new Types.ObjectId(),
          applicationId: appAId,
          organizationId: orgAId,
          userId: userAId,
          status: 'ACTIVE',
          roles: ['editor'],
          metadata: { plan: 'enterprise' },
          populate: vi.fn().mockResolvedValue({
            _id: new Types.ObjectId(),
            applicationId: appAId,
            organizationId: orgAId,
            userId: { _id: userAId, email: 'usera@example.com' },
            status: 'ACTIVE',
            roles: ['editor'],
            metadata: { plan: 'enterprise' },
          }),
        } as any;
      }
      return {
        populate: vi.fn().mockResolvedValue(null),
      } as any;
    });

    // Successfully get App A user
    const appAUser = await applicationAccessService.getApplicationUser(appAId, userAId);
    expect(appAUser).toBeDefined();
    expect(appAUser.applicationId).toBe(appAId.toString());

    // Querying App B with userA's ID must fail with NotFoundError
    await expect(
      applicationAccessService.getApplicationUser(appBId, userAId),
    ).rejects.toThrow(NotFoundError);
  });

  /**
   * Scenario 5: Access Token issued for Tenant A cannot be used for Tenant B.
   */
  it('Scenario 5: Access Token Tenant Isolation: Token for Tenant A is rejected when used for Tenant B', async () => {
    const { accessToken } = await tokenService.issueAccessToken({
      userId: userAId,
      applicationId: appAId,
      organizationId: orgAId,
      scopes: ['openid', 'profile'],
    });

    // Valid for Tenant A
    const validPayload = await tokenService.verifyAccessToken(accessToken, {
      applicationId: appAId,
      organizationId: orgAId,
    });
    expect(validPayload.sub).toBe(userAId.toString());
    expect(validPayload.tenant_id).toBe(orgAId.toString());

    // Fails for Tenant B
    await expect(
      tokenService.verifyAccessToken(accessToken, {
        applicationId: appAId,
        organizationId: orgBId,
      }),
    ).rejects.toThrow(InvalidGrantError);

    // Fails for Application B
    await expect(
      tokenService.verifyAccessToken(accessToken, {
        applicationId: appBId,
        organizationId: orgAId,
      }),
    ).rejects.toThrow(InvalidGrantError);
  });

  /**
   * Scenario 6: Authorization Code issued for App A cannot be redeemed by App B or Tenant B.
   */
  it('Scenario 6: Authorization Code Isolation: Code for App A cannot be redeemed by App B', async () => {
    const rawCode = `ac_${new Types.ObjectId().toString()}`;
    const codeHash = (authorizationCodeService as any).hashAuthorizationCode(rawCode);

    const mockCodeDoc = {
      _id: new Types.ObjectId(),
      codeHash,
      clientId: 'client_app_a',
      applicationId: appAId,
      organizationId: orgAId,
      userId: userAId,
      sessionId: 'ses_123',
      redirectUri: 'https://app-a.com/cb',
      scopes: ['openid'],
      expiresAt: new Date(Date.now() + 60000),
      consumedAt: null,
      isExpired: () => false,
      isConsumed: () => false,
      save: vi.fn().mockResolvedValue(true),
    };

    vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockCodeDoc as any);

    // Redemption with App B's applicationId must fail with InvalidGrantError
    await expect(
      authorizationCodeService.validateAndConsumeCode({
        rawCode,
        clientId: 'client_app_a',
        redirectUri: 'https://app-a.com/cb',
        applicationId: appBId, // Mismatched application
        organizationId: orgAId,
      }),
    ).rejects.toThrow(InvalidGrantError);

    // Redemption with Tenant B's organizationId must fail with InvalidGrantError
    await expect(
      authorizationCodeService.validateAndConsumeCode({
        rawCode,
        clientId: 'client_app_a',
        redirectUri: 'https://app-a.com/cb',
        applicationId: appAId,
        organizationId: orgBId, // Mismatched tenant
      }),
    ).rejects.toThrow(InvalidGrantError);
  });

  /**
   * Scenario 7: Refresh Token for App A cannot produce a token for App B.
   */
  it('Scenario 7: Refresh Token Isolation: Refresh token for App A cannot be exchanged for App B', async () => {
    const rawRefreshToken = 'rt_valid_app_a_token_1234567890';
    const tokenHash = (tokenService as any).hashToken(rawRefreshToken);

    const mockRefreshDoc = {
      _id: new Types.ObjectId(),
      tokenId: 'rkt_123',
      sessionId: 'ses_123',
      userId: userAId,
      applicationId: appAId,
      organizationId: orgAId,
      tokenHash,
      status: 'ACTIVE',
      familyId: 'fam_123',
      expiresAt: new Date(Date.now() + 86400000 * 30),
      save: vi.fn().mockResolvedValue(true),
    };

    vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockRefreshDoc as any);

    // Attempting rotation with expectedContext of App B must fail
    await expect(
      tokenService.rotateRefreshToken(rawRefreshToken, {
        applicationId: appBId,
        organizationId: orgAId,
      }),
    ).rejects.toThrow(InvalidGrantError);

    // Attempting rotation with expectedContext of Tenant B must fail
    await expect(
      tokenService.rotateRefreshToken(rawRefreshToken, {
        applicationId: appAId,
        organizationId: orgBId,
      }),
    ).rejects.toThrow(InvalidGrantError);
  });
});
