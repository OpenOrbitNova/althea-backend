/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { ExternalIdentity } from '../../src/modules/providers/models/external-identity.model';
import { identityResolutionService } from '../../src/modules/providers/services/identity-resolution.service';
import { accountLinkingService } from '../../src/modules/identity/services/account-linking.service';
import { ConflictError, ValidationError } from '../../src/shared/errors';
import { AuditLog } from '../../src/modules/audit/models';

describe('Wildcard Epic: Multi-Provider Identity Resolution Suite (WILD-024)', () => {
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const user2Id = new Types.ObjectId('672b1234567890abcdef5678');

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  /**
   * Scenario 1 & 2: Same verified email across Google and GitHub resolves to the same global user!
   */
  it('Scenario 1 & 2: Google first, then GitHub with same verified email links to the same global user', async () => {
    const email = 'faizan@example.com';
    const mockUser = {
      _id: userId,
      email,
      displayName: 'Faizan Khan',
      status: 'ACTIVE',
      emailVerified: true,
      save: vi.fn().mockResolvedValue(true),
    };

    // Step 1: User does not exist, Google creates user
    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValueOnce(null);
    vi.spyOn(User, 'findOne').mockResolvedValueOnce(null);
    vi.spyOn(User.prototype, 'save').mockResolvedValue(true as any);
    vi.spyOn(ExternalIdentity.prototype, 'save').mockResolvedValue(true as any);

    const googleResult = await identityResolutionService.resolveExternalIdentity({
      provider: 'GOOGLE',
      providerUserId: 'google_sub_123',
      email,
      emailVerified: true,
      displayName: 'Faizan Khan',
    });

    expect(googleResult.isNewUser).toBe(true);

    // Step 2: Later, user authenticates with GitHub using the same verified email
    // ExternalIdentity(GITHUB + github_456) does not exist yet
    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValueOnce(null);
    // User with email faizan@example.com is found
    vi.spyOn(User, 'findOne').mockResolvedValueOnce(mockUser as any);
    vi.spyOn(User, 'findById').mockResolvedValueOnce(mockUser as any);
    // ExternalIdentity does not belong to another user
    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValueOnce(null);

    const githubResult = await identityResolutionService.resolveExternalIdentity({
      provider: 'GITHUB',
      providerUserId: 'github_sub_456',
      email,
      emailVerified: true,
      displayName: 'Faizan Khan',
    });

    // CRITICAL SPEC REQUIREMENT: Resolved to the same user, no duplicate created!
    expect(githubResult.isNewUser).toBe(false);
    expect(githubResult.isNewLink).toBe(true);
    expect(githubResult.user._id.toString()).toBe(userId.toString());
  });

  /**
   * Scenario 3: Different verified emails create separate users.
   */
  it('Scenario 3: Different verified emails create separate global users', async () => {
    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(null);
    vi.spyOn(User, 'findOne').mockResolvedValue(null);
    vi.spyOn(User.prototype, 'save').mockResolvedValue(true as any);
    vi.spyOn(ExternalIdentity.prototype, 'save').mockResolvedValue(true as any);

    const user1 = await identityResolutionService.resolveExternalIdentity({
      provider: 'GOOGLE',
      providerUserId: 'google_111',
      email: 'user1@example.com',
      emailVerified: true,
    });

    const user2 = await identityResolutionService.resolveExternalIdentity({
      provider: 'GITHUB',
      providerUserId: 'github_222',
      email: 'user2@example.com',
      emailVerified: true,
    });

    expect(user1.isNewUser).toBe(true);
    expect(user2.isNewUser).toBe(true);
  });

  /**
   * Scenario 4: Unverified email collision must NOT silently merge.
   */
  it('Scenario 4: Unverified email collision rejects automatic merge with ACCOUNT_LINKING_REQUIRED', async () => {
    const mockExistingUser = {
      _id: userId,
      email: 'victim@example.com',
      status: 'ACTIVE',
    };

    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(null);
    vi.spyOn(User, 'findOne').mockResolvedValue(mockExistingUser as any);

    await expect(
      identityResolutionService.resolveExternalIdentity({
        provider: 'GITHUB',
        providerUserId: 'attacker_github_id',
        email: 'victim@example.com',
        emailVerified: false, // UNVERIFIED!
      }),
    ).rejects.toThrow(ConflictError);
  });

  /**
   * Scenario 5: Existing provider identity resolves directly without checking email.
   */
  it('Scenario 5: Existing provider identity resolves directly to linked user', async () => {
    const mockIdentity = {
      _id: new Types.ObjectId(),
      userId,
      provider: 'GOOGLE',
      providerUserId: 'google_sub_existing',
      providerEmail: 'faizan@example.com',
      save: vi.fn().mockResolvedValue(true),
    };
    const mockUser = {
      _id: userId,
      email: 'faizan@example.com',
      status: 'ACTIVE',
    };

    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(mockIdentity as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

    const result = await identityResolutionService.resolveExternalIdentity({
      provider: 'GOOGLE',
      providerUserId: 'google_sub_existing',
    });

    expect(result.isNewUser).toBe(false);
    expect(result.isNewLink).toBe(false);
    expect(result.user._id.toString()).toBe(userId.toString());
  });

  /**
   * Scenario 6: Identity conflict — external identity already linked to another user cannot be stolen.
   */
  it('Scenario 6: External identity already belonging to User 001 cannot be attached to User 002', async () => {
    const existingIdentity = {
      _id: new Types.ObjectId(),
      userId: user2Id, // Belongs to User 2
      provider: 'GOOGLE',
      providerUserId: 'google_sub_stolen',
    };

    vi.spyOn(User, 'findById').mockResolvedValue({ _id: userId, status: 'ACTIVE' } as any);
    vi.spyOn(ExternalIdentity, 'findOne').mockResolvedValue(existingIdentity as any);

    await expect(
      identityResolutionService.linkExternalIdentityToUser(userId, {
        provider: 'GOOGLE',
        providerUserId: 'google_sub_stolen',
      }),
    ).rejects.toThrow(ConflictError);
  });

  /**
   * Scenario 7 & 8: Account unlinking safety invariant — cannot remove last auth method.
   */
  it('Scenario 7 & 8: Account unlinking enforces safety invariant: cannot remove sole authentication method', async () => {
    vi.spyOn(User, 'findById').mockResolvedValue({ _id: userId, status: 'ACTIVE' } as any);

    // User has NO password credential and only 1 external provider (GITHUB)
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(null);
    vi.spyOn(ExternalIdentity, 'find').mockResolvedValue([
      {
        _id: new Types.ObjectId(),
        provider: 'GITHUB',
        providerUserId: 'gh_123',
      },
    ] as any);

    // Attempting to unlink GITHUB must fail
    await expect(
      accountLinkingService.unlinkProvider(userId, 'GITHUB'),
    ).rejects.toThrow(ValidationError);

    // Now assume user has password credential
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({ _id: new Types.ObjectId() } as any);
    const deleteSpy = vi.spyOn(ExternalIdentity, 'deleteOne').mockResolvedValue({} as any);

    await accountLinkingService.unlinkProvider(userId, 'GITHUB');
    expect(deleteSpy).toHaveBeenCalledTimes(1);
  });

  /**
   * Scenario 9: Duplicate detection finds potential accounts with matching email.
   */
  it('Scenario 9: Duplicate detection identifies potential duplicate accounts', async () => {
    vi.spyOn(User, 'findById').mockResolvedValue({
      _id: userId,
      email: 'shared@example.com',
    } as any);

    const mockDuplicate = {
      _id: user2Id,
      email: 'shared@example.com',
      displayName: 'Duplicate Account',
      status: 'ACTIVE',
      createdAt: new Date(),
    };

    vi.spyOn(User, 'find').mockReturnValue({
      select: vi.fn().mockResolvedValue([mockDuplicate]),
    } as any);

    const result = await accountLinkingService.findPotentialDuplicates(userId);
    expect(result.duplicates).toHaveLength(1);
    expect(result.duplicates[0].id).toBe(user2Id.toString());
  });
});

