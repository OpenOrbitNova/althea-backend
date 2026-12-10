import crypto from 'crypto';
import { Types } from 'mongoose';
import { User, PasswordCredential } from '../models';
import { ExternalIdentity, ExternalIdentityDocument } from '../../providers/models/external-identity.model';
import { identityResolutionService } from '../../providers/services/identity-resolution.service';
import { ExternalIdentityProfile } from '../../providers/types/external-identity.types';
import { AuditLog } from '../../audit/models';
import {
  NotFoundError,
  ValidationError,
  ForbiddenError,
} from '../../../shared/errors';
import { getLogger } from '../../../config';
import { RequestContext } from '../../providers/types';

export interface ConnectedIdentitiesResult {
  hasPassword: boolean;
  providers: {
    id: string;
    provider: string;
    providerEmail?: string;
    linkedAt: Date;
    lastUsedAt?: Date;
  }[];
}

export class AccountLinkingService {
  /**
   * WILD-012: Returns all authentication methods connected to the global Alethia user account.
   */
  async getConnectedIdentities(userId: string | Types.ObjectId): Promise<ConnectedIdentitiesResult> {
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;

    const user = await User.findById(userObjectId);
    if (!user) {
      throw new NotFoundError('User not found');
    }

    const [passwordCredential, externalIdentities] = await Promise.all([
      PasswordCredential.findOne({ userId: userObjectId }),
      ExternalIdentity.find({ userId: userObjectId }).sort({ createdAt: 1 }),
    ]);

    return {
      hasPassword: Boolean(passwordCredential),
      providers: externalIdentities.map((identity) => ({
        id: identity._id.toString(),
        provider: identity.provider,
        providerEmail: identity.providerEmail,
        linkedAt: identity.createdAt,
        lastUsedAt: identity.updatedAt || identity.createdAt,
      })),
    };
  }

  /**
   * WILD-012: Connects an external provider to an existing authenticated Alethia user.
   */
  async linkProvider(
    userId: string | Types.ObjectId,
    profile: ExternalIdentityProfile,
    ctx: RequestContext = {},
  ): Promise<ExternalIdentityDocument> {
    return identityResolutionService.linkExternalIdentityToUser(userId, profile, ctx);
  }

  /**
   * WILD-012 & ALE-BE-061: Safely unlinks an external provider identity from the global Alethia user account.
   * Safety Invariant: User CANNOT remove their final usable authentication method without establishing another method.
   * Ownership Invariant: User CANNOT remove an identity belonging to another user.
   */
  async unlinkProvider(
    userId: string | Types.ObjectId,
    providerOrId: string,
    ctx: RequestContext = {},
  ): Promise<void> {
    const logger = getLogger();
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;
    const trimmedInput = providerOrId.trim();

    const user = await User.findById(userObjectId);
    if (!user) {
      throw new NotFoundError('User not found');
    }

    const [passwordCredential, externalIdentities] = await Promise.all([
      PasswordCredential.findOne({ userId: userObjectId }),
      ExternalIdentity.find({ userId: userObjectId }),
    ]);

    const isObjectId = Types.ObjectId.isValid(trimmedInput) && trimmedInput.length === 24;
    let targetIdentity: ExternalIdentityDocument | undefined;

    if (isObjectId) {
      targetIdentity = externalIdentities.find(
        (ident) => ident._id.toString() === trimmedInput,
      );
      if (!targetIdentity) {
        // Enforce ownership: check if the identity exists for another user
        const foreignIdentity = await ExternalIdentity.findById(trimmedInput);
        if (foreignIdentity) {
          throw new ForbiddenError('Cannot disconnect an identity belonging to another user');
        }
        throw new NotFoundError('Connected account identity not found');
      }
    } else {
      const normalizedProvider = trimmedInput.toUpperCase();
      targetIdentity = externalIdentities.find(
        (ident) => ident.provider === normalizedProvider,
      );
      if (!targetIdentity) {
        throw new NotFoundError(`No connected ${normalizedProvider} account found for this user`);
      }
    }

    // Safety Invariant check: Cannot unlink last auth method
    const hasPassword = Boolean(passwordCredential);
    const hasOtherProviders = externalIdentities.length > 1;

    if (!hasPassword && !hasOtherProviders) {
      logger.warn(
        { userId: userObjectId, provider: targetIdentity.provider },
        '[AccountLinkingService] Unlink rejected: Cannot remove sole authentication method',
      );
      throw new ValidationError(
        'Cannot remove your only authentication method. Please set up a password or link another provider before disconnecting this account.',
        'LAST_AUTH_METHOD',
      );
    }

    await ExternalIdentity.deleteOne({ _id: targetIdentity._id });

    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'EXTERNAL_IDENTITY_UNLINKED',
      userId: userObjectId,
      organizationId: ctx.organizationId as Types.ObjectId | undefined,
      applicationId: ctx.applicationId as Types.ObjectId | undefined,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: targetIdentity.provider,
        providerUserId: targetIdentity.providerUserId,
      },
    });

    logger.info(
      { userId: userObjectId, provider: targetIdentity.provider },
      '[AccountLinkingService] External provider unlinked successfully',
    );
  }

  /**
   * WILD-014: Identifies potential duplicate accounts based on email address or external profiles.
   */
  async findPotentialDuplicates(userId: string | Types.ObjectId) {
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;
    const user = await User.findById(userObjectId);
    if (!user) {
      throw new NotFoundError('User not found');
    }

    if (!user.email) {
      return { duplicates: [] };
    }

    // Search for other users with identical normalized email
    const duplicateUsers = await User.find({
      _id: { $ne: user._id },
      email: user.email.toLowerCase(),
    }).select('email displayName createdAt status');

    return {
      duplicates: duplicateUsers.map((u) => ({
        id: u._id.toString(),
        email: u.email,
        displayName: u.displayName,
        status: u.status,
        createdAt: u.createdAt,
      })),
    };
  }
}

export const accountLinkingService = new AccountLinkingService();
