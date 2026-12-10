/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import { oauthRevocationService } from '../../src/modules/oauth/services/oauth-revocation.service';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';
import { Application } from '../../src/modules/applications/models';
import { RefreshToken } from '../../src/modules/tokens/models/refresh-token.model';
import { AuditLog } from '../../src/modules/audit/models';
import * as cryptoInfra from '../../src/infrastructure/crypto';

describe('Epic 20: OAuth Revocation Unit Tests (ALE-BE-058 / RFC 7009)', () => {
  const appId = new Types.ObjectId('672b1234567890abcdef1111');
  const otherAppId = new Types.ObjectId('672b1234567890abcdef2222');
  const orgId = new Types.ObjectId('672b1234567890abcdef3333');
  const userId = new Types.ObjectId('672b1234567890abcdef4444');
  const clientId = 'client_storefront_app';
  const rawToken = 'rt_valid_test_entropy_token_12345';

  const mockApp = {
    _id: appId,
    clientId,
    organizationId: orgId,
    status: 'ACTIVE',
    clientSecretHash: undefined,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
  });

  describe('Client Authentication', () => {
    it('should reject when client_id is missing', async () => {
      await expect(
        oauthRevocationService.revokeToken({
          token: rawToken,
          client_id: '',
        }),
      ).rejects.toThrow(OAuthProtocolError);

      try {
        await oauthRevocationService.revokeToken({ token: rawToken });
      } catch (err: any) {
        expect(err.oauthError).toBe('invalid_client');
        expect(err.statusCode).toBe(401);
      }
    });

    it('should reject when client is not found in database', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(null);

      try {
        await oauthRevocationService.revokeToken({
          client_id: 'unknown_client',
          token: rawToken,
        });
        expect.unreachable('Should have thrown');
      } catch (err: any) {
        expect(err).toBeInstanceOf(OAuthProtocolError);
        expect(err.oauthError).toBe('invalid_client');
        expect(err.statusCode).toBe(401);
      }
    });

    it('should reject when client is deactivated', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue({
        ...mockApp,
        status: 'DEACTIVATED',
      } as any);

      await expect(
        oauthRevocationService.revokeToken({
          client_id: clientId,
          token: rawToken,
        }),
      ).rejects.toThrow(OAuthProtocolError);
    });

    it('should reject when confidential client provides invalid secret', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue({
        ...mockApp,
        clientSecretHash: 'argon2_hashed_secret',
      } as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(false);

      try {
        await oauthRevocationService.revokeToken({
          client_id: clientId,
          client_secret: 'wrong_secret',
          token: rawToken,
        });
        expect.unreachable('Should have thrown');
      } catch (err: any) {
        expect(err.oauthError).toBe('invalid_client');
        expect(err.statusCode).toBe(401);
      }
    });
  });

  describe('Token Parameter Validation', () => {
    it('should reject missing token parameter with invalid_request 400', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);

      try {
        await oauthRevocationService.revokeToken({
          client_id: clientId,
          token: '',
        });
        expect.unreachable('Should have thrown');
      } catch (err: any) {
        expect(err.oauthError).toBe('invalid_request');
        expect(err.statusCode).toBe(400);
      }
    });
  });

  describe('RFC 7009 Non-Leakage & Unknown Token Behavior', () => {
    it('should return success: true for unknown or nonexistent token', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(null);

      const result = await oauthRevocationService.revokeToken({
        client_id: clientId,
        token: 'rt_nonexistent_token_9999',
      });

      expect(result).toEqual({ success: true });
    });
  });

  describe('Client Isolation & Cross-Client Revocation Protection', () => {
    it('should reject when client attempts to revoke token issued to another client', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);

      const mockForeignToken = {
        tokenId: 'rkt_foreign_123',
        applicationId: otherAppId, // Different application ID!
        familyId: 'fam_foreign_123',
        status: 'ACTIVE',
      };
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockForeignToken as any);

      try {
        await oauthRevocationService.revokeToken({
          client_id: clientId,
          token: rawToken,
        });
        expect.unreachable('Should have thrown');
      } catch (err: any) {
        expect(err).toBeInstanceOf(OAuthProtocolError);
        expect(err.oauthError).toBe('unauthorized_client');
        expect(err.statusCode).toBe(403);
      }
    });
  });

  describe('Successful Revocation & Family Cascade', () => {
    it('should revoke token, cascade to family, and record audit event', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);

      const mockTokenDoc = {
        tokenId: 'rkt_valid_123',
        applicationId: appId,
        organizationId: orgId,
        userId,
        familyId: 'fam_valid_123',
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockTokenDoc as any);
      const updateManySpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const result = await oauthRevocationService.revokeToken(
        {
          client_id: clientId,
          token: rawToken,
          token_type_hint: 'refresh_token',
        },
        { urc: '00000000-0000-4000-8000-000000000001' },
      );

      expect(result).toEqual({ success: true });
      expect(mockTokenDoc.status).toBe('REVOKED');
      expect(mockTokenDoc.save).toHaveBeenCalled();
      expect(updateManySpy).toHaveBeenCalledWith(
        { familyId: 'fam_valid_123' },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'TOKEN_REVOKED',
          userId,
          applicationId: appId,
        }),
      );
    });
  });
});
