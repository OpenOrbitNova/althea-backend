/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Types } from 'mongoose';
import { User } from '../../src/modules/identity/models';
import { ExternalIdentity } from '../../src/modules/providers/models';
import { AuditLog } from '../../src/modules/audit/models';
import { identityResolutionService } from '../../src/modules/providers/services/identity-resolution.service';
import { ConflictError, ForbiddenError } from '../../src/shared/errors';

describe('Epic 10: Identity Resolution & Linking (ALE-BE-033)', () => {
  const existingUserId = new Types.ObjectId('672b1234567890abcdef1111');

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  describe('Existing Identity Resolution', () => {
    it('should resolve existing Alethia user without creating duplicate user or external identity', async () => {
      const mockUser = {
        _id: existingUserId,
        email: 'existing.google@example.com',
        displayName: 'Existing User',
        status: 'ACTIVE',
      };

      const mockIdentity = {
        _id: new Types.ObjectId(),
        userId: existingUserId,
        provider: 'GOOGLE',
        providerUserId: 'google_sub_12345',
        providerEmail: 'existing.google@example.com',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(mockIdentity as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      const userSaveSpy = vi.spyOn(User.prototype, 'save');

      const result = await identityResolutionService.resolveExternalIdentity({
        provider: 'GOOGLE',
        providerUserId: 'google_sub_12345',
        email: 'existing.google@example.com',
        displayName: 'Existing User',
      });

      expect(result.isNewUser).toBe(false);
      expect(result.isNewLink).toBe(false);
      expect(result.user._id).toBe(existingUserId);
      expect(result.externalIdentity.providerUserId).toBe('google_sub_12345');
      expect(userSaveSpy).not.toHaveBeenCalled();
    });

    it('should reject login if associated user account is DEACTIVATED', async () => {
      const mockIdentity = {
        _id: new Types.ObjectId(),
        userId: existingUserId,
        provider: 'GOOGLE',
        providerUserId: 'google_sub_12345',
      };

      const mockDeactivatedUser = {
        _id: existingUserId,
        email: 'deactivated@example.com',
        status: 'DEACTIVATED',
      };

      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(mockIdentity as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockDeactivatedUser as any);

      await expect(
        identityResolutionService.resolveExternalIdentity({
          provider: 'GOOGLE',
          providerUserId: 'google_sub_12345',
        }),
      ).rejects.toThrow(ForbiddenError);
    });

    it('should reject login if associated user account is SUSPENDED', async () => {
      const mockIdentity = {
        _id: new Types.ObjectId(),
        userId: existingUserId,
        provider: 'GOOGLE',
        providerUserId: 'google_sub_12345',
      };

      const mockSuspendedUser = {
        _id: existingUserId,
        email: 'suspended@example.com',
        status: 'SUSPENDED',
      };

      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(mockIdentity as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockSuspendedUser as any);

      await expect(
        identityResolutionService.resolveExternalIdentity({
          provider: 'GOOGLE',
          providerUserId: 'google_sub_12345',
        }),
      ).rejects.toThrow(ForbiddenError);
    });
  });

  describe('Unsafe Account Merging Prevention', () => {
    it('should REJECT automatic merging when email matches an existing user but external identity is not linked', async () => {
      // 1. External identity not found
      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(null);

      // 2. Existing user has the same email
      const existingUserWithEmail = {
        _id: existingUserId,
        email: 'alice@example.com',
        status: 'ACTIVE',
      };
      vi.spyOn(User, 'findOne').mockResolvedValue(existingUserWithEmail as any);

      await expect(
        identityResolutionService.resolveExternalIdentity({
          provider: 'GOOGLE',
          providerUserId: 'new_google_sub_99999',
          email: 'alice@example.com',
        }),
      ).rejects.toThrow(ConflictError);

      try {
        await identityResolutionService.resolveExternalIdentity({
          provider: 'GOOGLE',
          providerUserId: 'new_google_sub_99999',
          email: 'alice@example.com',
        });
      } catch (err: any) {
        expect(err.code).toBe('ACCOUNT_LINKING_REQUIRED');
        expect(err.message).toContain('An account with this email address already exists');
      }
    });
  });

  describe('New User Provisioning', () => {
    it('should provision new User and ExternalIdentity when neither identity nor email exists', async () => {
      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(null);
      vi.spyOn(User, 'findOne').mockResolvedValue(null);

      const userSaveSpy = vi.spyOn(User.prototype, 'save').mockResolvedValue(true as any);
      const identitySaveSpy = vi.spyOn(ExternalIdentity.prototype, 'save').mockResolvedValue(true as any);
      const auditSpy = vi.spyOn(AuditLog, 'create');

      const result = await identityResolutionService.resolveExternalIdentity({
        provider: 'GOOGLE',
        providerUserId: 'new_google_sub_55555',
        email: 'brandnew@example.com',
        emailVerified: true,
        firstName: 'Brand',
        lastName: 'New',
        displayName: 'Brand New',
        avatarUrl: 'https://lh3.googleusercontent.com/avatar.jpg',
      });

      expect(result.isNewUser).toBe(true);
      expect(result.isNewLink).toBe(true);
      expect(userSaveSpy).toHaveBeenCalled();
      expect(identitySaveSpy).toHaveBeenCalled();

      // Check audit events for new registration & link
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'USER_REGISTERED',
          metadata: expect.objectContaining({ method: 'GOOGLE' }),
        }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'EXTERNAL_IDENTITY_LINKED',
          metadata: expect.objectContaining({ provider: 'GOOGLE', providerUserId: 'new_google_sub_55555' }),
        }),
      );
    });
  });

  describe('Explicit Multi-Provider Linking', () => {
    it('should allow linking multiple external identities to the same user account', async () => {
      const activeUser = {
        _id: existingUserId,
        email: 'dev@acme.com',
        status: 'ACTIVE',
      };
      vi.spyOn(User, 'findById').mockResolvedValue(activeUser as any);
      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(null); // Not already linked
      vi.spyOn(ExternalIdentity.prototype, 'save').mockResolvedValue(true as any);

      // Link Google
      const linkedGoogle = await identityResolutionService.linkExternalIdentityToUser(
        existingUserId,
        {
          provider: 'GOOGLE',
          providerUserId: 'google_id_777',
          email: 'dev@acme.com',
        },
      );
      expect(linkedGoogle.provider).toBe('GOOGLE');
      expect(linkedGoogle.userId.equals(existingUserId)).toBe(true);

      // Link GitHub for the same user
      const linkedGithub = await identityResolutionService.linkExternalIdentityToUser(
        existingUserId,
        {
          provider: 'GITHUB',
          providerUserId: 'github_id_888',
          email: 'dev@acme.com',
        },
      );
      expect(linkedGithub.provider).toBe('GITHUB');
      expect(linkedGithub.userId.equals(existingUserId)).toBe(true);
    });

    it('should reject linking if external identity is already claimed by another user', async () => {
      const anotherUserId = new Types.ObjectId('672b1234567890abcdef2222');
      const activeUser = {
        _id: existingUserId,
        status: 'ACTIVE',
      };
      vi.spyOn(User, 'findById').mockResolvedValue(activeUser as any);

      // External identity already linked to anotherUserId
      vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue({
        _id: new Types.ObjectId(),
        userId: anotherUserId,
        provider: 'GOOGLE',
        providerUserId: 'google_id_777',
      } as any);

      await expect(
        identityResolutionService.linkExternalIdentityToUser(existingUserId, {
          provider: 'GOOGLE',
          providerUserId: 'google_id_777',
        }),
      ).rejects.toThrow(ConflictError);
    });
  });
});

