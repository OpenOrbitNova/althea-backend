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
   * WILD-012: Safely unlinks an external provider identity from the global Alethia user account.
   * Safety Invariant: User CANNOT remove their final usable authentication method without establishing another method.
   */
  async unlinkProvider(
    userId: string | Types.ObjectId,
    provider: string,
    ctx: RequestContext = {},
  ): Promise<void> {
    const logger = getLogger();
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;
    const normalizedProvider = provider.trim().toUpperCase();

    const user = await User.findById(userObjectId);
    if (!user) {
      throw new NotFoundError('User not found');
    }

    const [passwordCredential, externalIdentities] = await Promise.all([
      PasswordCredential.findOne({ userId: userObjectId }),
      ExternalIdentity.find({ userId: userObjectId }),
    ]);

    const targetIdentity = externalIdentities.find(
      (ident) => ident.provider === normalizedProvider,
    );

    if (!targetIdentity) {
      throw new NotFoundError(`No connected ${normalizedProvider} account found for this user`);
    }

    // Safety Invariant check: Cannot unlink last auth method
    const hasPassword = Boolean(passwordCredential);
    const hasOtherProviders = externalIdentities.length > 1;

    if (!hasPassword && !hasOtherProviders) {
      logger.warn(
        { userId: userObjectId, provider: normalizedProvider },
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
        provider: normalizedProvider,
        providerUserId: targetIdentity.providerUserId,
      },
    });

    logger.info(
      { userId: userObjectId, provider: normalizedProvider },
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
