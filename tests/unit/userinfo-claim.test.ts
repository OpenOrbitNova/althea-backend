/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import { claimService } from '../../src/modules/oidc/services/claim.service';
import { userInfoService } from '../../src/modules/oidc/services/userinfo.service';
import { User } from '../../src/modules/identity/models';
import { Application } from '../../src/modules/applications/models';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';

describe('Epic 16: Claim Service & UserInfo Service Unit Tests (ALE-BE-046)', () => {
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const clientId = 'alethia_app_storefront_client_123';

  const mockUser: any = {
    _id: userId,
    email: 'faizan@example.com',
    emailVerified: true,
    displayName: 'Faizan Khan',
    firstName: 'Faizan',
    lastName: 'Khan',
    username: 'faizankhan',
    avatarUrl: 'https://example.com/avatar.png',
    status: 'ACTIVE',
  };

  const mockApp: any = {
    clientId,
    status: 'ACTIVE',
    organizationId: orgId,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
  });

  describe('ClaimService.buildClaims', () => {
    it('should return only sub when only openid scope is granted', () => {
      const claims = claimService.buildClaims(mockUser, ['openid']);

      expect(claims).toEqual({
        sub: userId.toString(),
      });
      expect(claims.email).toBeUndefined();
      expect(claims.name).toBeUndefined();
    });

    it('should return email claims when openid and email scopes are granted', () => {
      const claims = claimService.buildClaims(mockUser, ['openid', 'email']);

      expect(claims.sub).toBe(userId.toString());
      expect(claims.email).toBe('faizan@example.com');
      expect(claims.email_verified).toBe(true);
      expect(claims.name).toBeUndefined();
      expect(claims.picture).toBeUndefined();
    });

    it('should return profile claims when openid and profile scopes are granted', () => {
      const claims = claimService.buildClaims(mockUser, ['openid', 'profile']);

      expect(claims.sub).toBe(userId.toString());
      expect(claims.name).toBe('Faizan Khan');
      expect(claims.given_name).toBe('Faizan');
      expect(claims.family_name).toBe('Khan');
      expect(claims.preferred_username).toBe('faizankhan');
      expect(claims.picture).toBe('https://example.com/avatar.png');
      expect(claims.email).toBeUndefined();
    });

    it('should omit missing optional profile fields completely rather than return null or empty values', () => {
      const sparseUser: any = {
        _id: userId,
        email: 'sparse@example.com',
        emailVerified: false,
        status: 'ACTIVE',
      };

      const claims = claimService.buildClaims(sparseUser, ['openid', 'profile', 'email']);

      expect(claims.sub).toBe(userId.toString());
      expect(claims.email).toBe('sparse@example.com');
      expect(claims.email_verified).toBe(false);

      // Absent fields must be undefined/omitted
      expect(claims.name).toBeUndefined();
      expect(claims.given_name).toBeUndefined();
      expect(claims.family_name).toBeUndefined();
      expect(claims.picture).toBeUndefined();
      expect(claims).not.toHaveProperty('picture');
    });

    it('should ignore unsupported scopes and not leak unauthorized claims', () => {
      const claims = claimService.buildClaims(mockUser, ['openid', 'read:admin', 'billing']);

      expect(claims).toEqual({
        sub: userId.toString(),
      });
    });
  });

  describe('UserInfoService.getUserInfo', () => {
    it('should successfully return user claims for valid principal', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

      const claims = await userInfoService.getUserInfo({
        userId: userId.toString(),
        clientId,
        scopes: ['openid', 'profile', 'email'],
        issuer: 'https://auth.alethia.com',
        audience: clientId,
      });

      expect(claims.sub).toBe(userId.toString());
      expect(claims.name).toBe('Faizan Khan');
      expect(claims.email).toBe('faizan@example.com');
    });

    it('should reject when user does not exist', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
      vi.spyOn(User, 'findById').mockResolvedValue(null);

      await expect(
        userInfoService.getUserInfo({
          userId: userId.toString(),
          clientId,
          scopes: ['openid'],
          issuer: 'https://auth.alethia.com',
          audience: clientId,
        }),
      ).rejects.toThrow(OAuthProtocolError);
    });

    it('should reject when user is SUSPENDED or DEACTIVATED', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
      vi.spyOn(User, 'findById').mockResolvedValue({
        ...mockUser,
        status: 'SUSPENDED',
      } as any);

      await expect(
        userInfoService.getUserInfo({
          userId: userId.toString(),
          clientId,
          scopes: ['openid'],
          issuer: 'https://auth.alethia.com',
          audience: clientId,
        }),
      ).rejects.toThrow(/suspended/i);
    });

    it('should reject when client application is INACTIVE or DEACTIVATED', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue({
        ...mockApp,
        status: 'INACTIVE',
      } as any);

      await expect(
        userInfoService.getUserInfo({
          userId: userId.toString(),
          clientId,
          scopes: ['openid'],
          issuer: 'https://auth.alethia.com',
          audience: clientId,
        }),
      ).rejects.toThrow(/inactive/i);
    });
  });
});

