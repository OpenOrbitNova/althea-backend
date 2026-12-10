/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { TokenRequestValidator } from '../../src/modules/oauth/validators/token-request.validator';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';
import { tokenService } from '../../src/modules/tokens/services/token.service';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { oauthTokenService } from '../../src/modules/oauth/services/oauth-token.service';
import { Application } from '../../src/modules/applications/models';
import { Organization } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { Session, ApplicationSession } from '../../src/modules/sessions/models';
import { AuditLog } from '../../src/modules/audit/models';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { idTokenService } from '../../src/modules/oauth/services/id-token.service';

describe('Epic 17: Refresh Tokens Unit Tests (ALE-BE-047 to ALE-BE-050)', () => {
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const clientId = 'alethia_app_storefront_123';
  const sessionId = 'ses_test_session_123';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
  });

  describe('TokenRequestValidator (refresh_token grant)', () => {
    it('should validate valid refresh_token request', () => {
      const result = TokenRequestValidator.validate({
        grant_type: 'refresh_token',
        refresh_token: 'rt_mock_entropy_1234567890',
        client_id: clientId,
        scope: 'openid profile',
      });

      expect(result.grantType).toBe('refresh_token');
      if (result.grantType === 'refresh_token') {
        expect(result.refreshToken).toBe('rt_mock_entropy_1234567890');
        expect(result.clientId).toBe(clientId);
        expect(result.scope).toBe('openid profile');
      }
    });

    it('should reject missing refresh_token with invalid_request', () => {
      expect(() =>
        TokenRequestValidator.validate({
          grant_type: 'refresh_token',
          client_id: clientId,
        }),
      ).toThrow(OAuthProtocolError);
    });

    it('should reject missing client_id with invalid_client', () => {
      expect(() =>
        TokenRequestValidator.validate({
          grant_type: 'refresh_token',
          refresh_token: 'rt_test_token',
        }),
      ).toThrow(OAuthProtocolError);
    });
  });

  describe('RefreshToken Model Methods', () => {
    it('isExpired returns true if status is EXPIRED or expiresAt is past', () => {
      const pastDoc = new RefreshToken({
        tokenId: 'rkt_1',
        sessionId: 'ses_1',
        userId,
        applicationId: appId,
        tokenHash: 'abc',
        familyId: 'fam_1',
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() - 1000),
      });
      expect(pastDoc.isExpired()).toBe(true);

      const futureDoc = new RefreshToken({
        tokenId: 'rkt_2',
        sessionId: 'ses_1',
        userId,
        applicationId: appId,
        tokenHash: 'abc',
        familyId: 'fam_1',
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 60000),
      });
      expect(futureDoc.isExpired()).toBe(false);

      const statusExpiredDoc = new RefreshToken({
        tokenId: 'rkt_3',
        sessionId: 'ses_1',
        userId,
        applicationId: appId,
        tokenHash: 'abc',
        familyId: 'fam_1',
        status: 'EXPIRED',
        expiresAt: new Date(Date.now() + 60000),
      });
      expect(statusExpiredDoc.isExpired()).toBe(true);
    });

    it('isConsumed returns true if status is USED', () => {
      const usedDoc = new RefreshToken({
        tokenId: 'rkt_1',
        sessionId: 'ses_1',
        userId,
        applicationId: appId,
        tokenHash: 'abc',
        familyId: 'fam_1',
        status: 'USED',
        expiresAt: new Date(Date.now() + 60000),
      });
      expect(usedDoc.isConsumed()).toBe(true);
    });
  });

  describe('tokenService.issueRefreshToken (ALE-BE-047)', () => {
    it('issues an opaque refresh token with rt_ prefix and stores SHA-256 hash', async () => {
      vi.spyOn(RefreshToken, 'create').mockImplementation((data: any) => Promise.resolve(data as any));

      const result = await tokenService.issueRefreshToken({
        userId,
        applicationId: appId,
        organizationId: orgId,
        sessionId,
        scopes: ['openid', 'offline_access'],
      });

      expect(result.rawRefreshToken).toMatch(/^rt_[A-Za-z0-9_-]+/);
      const expectedHash = crypto.createHash('sha256').update(result.rawRefreshToken).digest('hex');
      expect(result.tokenDoc.tokenHash).toBe(expectedHash);
      expect(result.tokenDoc.status).toBe('ACTIVE');
      expect(result.tokenDoc.familyId).toMatch(/^fam_[A-Za-z0-9_-]+/);
      expect(result.tokenDoc.scopes).toEqual(['openid', 'offline_access']);
    });
  });

  describe('oauthTokenService.exchangeToken with refresh_token (ALE-BE-048 to ALE-BE-050)', () => {
    const rawRefreshToken = 'rt_valid_test_refresh_token_12345';
    const tokenHash = crypto.createHash('sha256').update(rawRefreshToken).digest('hex');
    const familyId = 'fam_lineage_001';

    const mockApp = {
      _id: appId,
      clientId,
      organizationId: orgId,
      status: 'ACTIVE',
      clientSecretHash: 'mock_hash',
    };

    const mockOrg = {
      _id: orgId,
      status: 'ACTIVE',
    };

    const mockUser = {
      _id: userId,
      status: 'ACTIVE',
      email: 'user@example.com',
    };

    const mockActiveTokenDoc = {
      _id: new Types.ObjectId(),
      tokenId: 'rkt_active_001',
      sessionId,
      userId,
      applicationId: appId,
      organizationId: orgId,
      tokenHash,
      familyId,
      status: 'ACTIVE',
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      issuedAt: new Date(),
      expiresAt: new Date(Date.now() + 86400000),
      isExpired: () => false,
      isConsumed: () => false,
      save: vi.fn().mockResolvedValue(true),
    };

    beforeEach(() => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(Session, 'findOne').mockResolvedValue({ sessionId, status: 'ACTIVE' } as any);
      vi.spyOn(ApplicationSession, 'findOne').mockResolvedValue({ sessionId, status: 'ACTIVE' } as any);
      vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      vi.spyOn(accessTokenService, 'generateAccessToken').mockResolvedValue({
        accessToken: 'mock_access_token_jwt',
        expiresIn: 900,
      });
      vi.spyOn(idTokenService, 'generateIdToken').mockResolvedValue('mock_id_token_jwt');
    });

    it('successfully rotates refresh token (ALE-BE-048 & ALE-BE-049)', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockActiveTokenDoc as any);
      vi.spyOn(RefreshToken, 'findOneAndUpdate').mockResolvedValue({
        ...mockActiveTokenDoc,
        status: 'USED',
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const nextRawToken = 'rt_next_rotated_token_67890';
      vi.spyOn(tokenService, 'issueRefreshToken').mockResolvedValue({
        rawRefreshToken: nextRawToken,
        tokenDoc: {
          tokenId: 'rkt_successor_002',
          familyId,
          status: 'ACTIVE',
        } as any,
      });

      const response = await oauthTokenService.exchangeToken({
        grant_type: 'refresh_token',
        refresh_token: rawRefreshToken,
        client_id: clientId,
      });

      expect(response.access_token).toBe('mock_access_token_jwt');
      expect(response.refresh_token).toBe(nextRawToken);
      expect(response.id_token).toBe('mock_id_token_jwt');
      expect(response.scope).toBe('openid profile email offline_access');
    });

    it('handles downscoping when client requests subset of granted scopes', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockActiveTokenDoc as any);
      vi.spyOn(RefreshToken, 'findOneAndUpdate').mockResolvedValue({
        ...mockActiveTokenDoc,
        status: 'USED',
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const nextRawToken = 'rt_next_rotated_token_67890';
      vi.spyOn(tokenService, 'issueRefreshToken').mockResolvedValue({
        rawRefreshToken: nextRawToken,
        tokenDoc: {
          tokenId: 'rkt_successor_002',
          familyId,
          status: 'ACTIVE',
        } as any,
      });

      const response = await oauthTokenService.exchangeToken({
        grant_type: 'refresh_token',
        refresh_token: rawRefreshToken,
        client_id: clientId,
        scope: 'openid profile',
      });

      expect(response.scope).toBe('openid profile');
    });

    it('rejects downscoping if requested scope exceeds originally granted scopes', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockActiveTokenDoc as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
          scope: 'openid admin_privileges',
        }),
      ).rejects.toThrow(OAuthProtocolError);
    });

    it('ALE-BE-050: Detects reuse of USED token, revokes entire family and session, logs audit', async () => {
      const usedTokenDoc = {
        ...mockActiveTokenDoc,
        status: 'USED',
        tokenId: 'rkt_already_used_999',
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(usedTokenDoc as any);
      const updateManyTokensSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const updateManySessionsSpy = vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      const updateManyAppSessionsSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditCreateSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Refresh token reuse detected. Please re-authenticate.');

      // Family revoked
      expect(updateManyTokensSpy).toHaveBeenCalledWith(
        { familyId },
        expect.objectContaining({ status: 'REVOKED' }),
      );

      // Session revoked
      expect(updateManySessionsSpy).toHaveBeenCalledWith(
        { sessionId },
        expect.objectContaining({ status: 'REVOKED', revokedReason: 'Refresh token reuse detected' }),
      );
      expect(updateManyAppSessionsSpy).toHaveBeenCalledWith(
        { sessionId },
        expect.objectContaining({ status: 'REVOKED', revokedReason: 'Refresh token reuse detected' }),
      );

      // Audit logged
      expect(auditCreateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'REFRESH_TOKEN_REUSE_DETECTED',
          status: 'FAILURE',
        }),
      );
    });

    it('rejects when refresh token is revoked', async () => {
      const revokedDoc = {
        ...mockActiveTokenDoc,
        status: 'REVOKED',
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(revokedDoc as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Refresh token has been revoked');
    });

    it('rejects when refresh token is expired', async () => {
      const expiredDoc = {
        ...mockActiveTokenDoc,
        status: 'ACTIVE',
        isExpired: () => true,
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(expiredDoc as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Refresh token has expired');
    });

    it('rejects cross-application exchange', async () => {
      const wrongAppDoc = {
        ...mockActiveTokenDoc,
        applicationId: new Types.ObjectId('672b1234567890abcdef9999'),
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(wrongAppDoc as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Refresh token was not issued for this application');
    });

    it('rejects cross-tenant exchange', async () => {
      const wrongOrgDoc = {
        ...mockActiveTokenDoc,
        organizationId: new Types.ObjectId('672b1234567890abcdef8888'),
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(wrongOrgDoc as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Refresh token was not issued for this tenant');
    });

    it('rejects when associated user is suspended or disabled', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockActiveTokenDoc as any);
      vi.spyOn(User, 'findById').mockResolvedValue({
        _id: userId,
        status: 'SUSPENDED',
      } as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Associated user account is disabled or suspended');
    });

    it('rejects when associated session is revoked', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockActiveTokenDoc as any);
      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId,
        status: 'REVOKED',
      } as any);

      await expect(
        oauthTokenService.exchangeToken({
          grant_type: 'refresh_token',
          refresh_token: rawRefreshToken,
          client_id: clientId,
        }),
      ).rejects.toThrow('Associated session is inactive or revoked');
    });
  });
});

