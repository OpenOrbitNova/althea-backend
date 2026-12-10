import crypto from 'crypto';
import { Types } from 'mongoose';
import { User, UserDocument } from '../../identity/models/user.model';
import { Application, ApplicationUser } from '../../applications/models';
import { domainPolicyService } from '../../applications/services/domain-policy.service';
import { ExternalIdentity, ExternalIdentityDocument } from '../models/external-identity.model';
import { ExternalIdentityProfile } from '../types/external-identity.types';
import { AuditLog } from '../../audit/models';
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from '../../../shared/errors';
import { getLogger } from '../../../config';

import { RequestContext } from '../types';

export interface IdentityResolutionResult {
  user: UserDocument;
  externalIdentity: ExternalIdentityDocument;
  isNewUser: boolean;
  isNewLink: boolean;
}

export class IdentityResolutionService {
  /**
   * Resolves or provisions an Alethia user identity from an external provider profile.
   *
   * Security Invariants:
   * 1. Primary lookup uses stable provider identifier (provider + providerUserId).
   * 2. Unsafe automatic account merging via email alone is rejected with ACCOUNT_LINKING_REQUIRED.
   * 3. Suspended or deactivated users cannot bypass account restrictions via OAuth.
   * 4. Multi-provider linking is supported: one Alethia User can have multiple ExternalIdentity links.
   */
  async resolveExternalIdentity(
    profile: ExternalIdentityProfile,
    ctx: RequestContext = {},
  ): Promise<IdentityResolutionResult> {
    const logger = getLogger();

    if (!profile.provider || !profile.providerUserId) {
      throw new ValidationError('Provider and providerUserId are required for identity resolution');
    }

    const normalizedProvider = profile.provider.trim().toUpperCase();
    const providerUserId = profile.providerUserId.trim();

    // Application Data Plane Resolution: strictly isolate application users per applicationId
    if (ctx.applicationId) {
      const appObjectId = new Types.ObjectId(String(ctx.applicationId));
      const app = await Application.findById(appObjectId);
      if (!app || app.status !== 'ACTIVE') {
        throw new ForbiddenError('Application is inactive or not found');
      }

      // 1. Check existing ApplicationUser by provider & providerUserId
      const existingAppUserByIdentity = await ApplicationUser.findOne({
        applicationId: appObjectId,
        'identities.provider': normalizedProvider.toLowerCase(),
        'identities.providerUserId': providerUserId,
      });

      if (existingAppUserByIdentity) {
        if (existingAppUserByIdentity.status === 'SUSPENDED' || existingAppUserByIdentity.status === 'REVOKED') {
          throw new ForbiddenError('Your account for this application has been suspended or revoked');
        }

        let modified = false;
        const identity = existingAppUserByIdentity.identities.find(
          (i) => i.provider.toLowerCase() === normalizedProvider.toLowerCase() && i.providerUserId === providerUserId,
        );
        if (identity && profile.email && identity.email !== profile.email) {
          identity.email = profile.email;
          modified = true;
        }
        if (profile.avatarUrl && !existingAppUserByIdentity.profile.avatarUrl) {
          existingAppUserByIdentity.profile.avatarUrl = profile.avatarUrl;
          modified = true;
        }
        existingAppUserByIdentity.lastLoginAt = new Date();
        if (modified) {
          await existingAppUserByIdentity.save();
        }

        logger.info(
          { userId: existingAppUserByIdentity._id, applicationId: appObjectId, provider: normalizedProvider },
          '[IdentityResolutionService] Resolved existing ApplicationUser identity',
        );

        return {
          user: existingAppUserByIdentity as any,
          externalIdentity: identity as any,
          isNewUser: false,
          isNewLink: false,
        };
      }

      // 2. Multi-Method Linking: check if ApplicationUser exists with this email for this application
      if (profile.email) {
        const normalizedEmail = profile.email.trim().toLowerCase();
        const existingAppUserByEmail = await ApplicationUser.findOne({
          applicationId: appObjectId,
          email: normalizedEmail,
        });

        if (existingAppUserByEmail) {
          if (existingAppUserByEmail.status === 'SUSPENDED' || existingAppUserByEmail.status === 'REVOKED') {
            throw new ForbiddenError('Your account for this application has been suspended or revoked');
          }

          // Link new provider to this ApplicationUser
          existingAppUserByEmail.identities.push({
            provider: normalizedProvider.toLowerCase(),
            providerUserId,
            email: normalizedEmail,
            profile: profile.rawProfile as Record<string, unknown>,
            linkedAt: new Date(),
          });
          if (!existingAppUserByEmail.authMethods.includes(normalizedProvider)) {
            existingAppUserByEmail.authMethods.push(normalizedProvider);
          }
          if (profile.avatarUrl && !existingAppUserByEmail.profile.avatarUrl) {
            existingAppUserByEmail.profile.avatarUrl = profile.avatarUrl;
          }
          existingAppUserByEmail.lastLoginAt = new Date();
          await existingAppUserByEmail.save();

          logger.info(
            { userId: existingAppUserByEmail._id, applicationId: appObjectId, provider: normalizedProvider },
            '[IdentityResolutionService] Linked external identity to existing ApplicationUser',
          );

          return {
            user: existingAppUserByEmail as any,
            externalIdentity: existingAppUserByEmail.identities[existingAppUserByEmail.identities.length - 1] as any,
            isNewUser: false,
            isNewLink: true,
          };
        }
      }

      // 3. New ApplicationUser Provisioning
      if (app.accessPolicy?.type === 'DOMAIN_RESTRICTED') {
        const isAllowed = profile.email
          ? domainPolicyService.isEmailAllowed(profile.email, app.accessPolicy.allowedDomains || [])
          : false;
        if (!isAllowed) {
          throw new ForbiddenError(
            'Registration restricted to permitted email domains for this application',
            'access_denied',
          );
        }
      }

      const normalizedEmail = profile.email
        ? profile.email.trim().toLowerCase()
        : `${providerUserId}@${normalizedProvider.toLowerCase()}.identity`;

      const newAppUser = await ApplicationUser.create({
        applicationId: appObjectId,
        organizationId: app.organizationId,
        email: normalizedEmail,
        authMethods: [normalizedProvider],
        identities: [
          {
            provider: normalizedProvider.toLowerCase(),
            providerUserId,
            email: profile.email ? profile.email.trim().toLowerCase() : undefined,
            profile: profile.rawProfile as Record<string, unknown>,
            linkedAt: new Date(),
          },
        ],
        profile: {
          firstName: profile.firstName,
          lastName: profile.lastName,
          displayName:
            profile.displayName ||
            [profile.firstName, profile.lastName].filter(Boolean).join(' ') ||
            normalizedEmail.split('@')[0],
          avatarUrl: profile.avatarUrl,
        },
        status: 'ACTIVE',
        roles: ['user'],
        emailVerified: Boolean(profile.emailVerified),
        lastLoginAt: new Date(),
      });

      await AuditLog.create({
        eventId: crypto.randomUUID(),
        eventType: 'USER_REGISTERED',
        userId: newAppUser._id,
        organizationId: app.organizationId,
        applicationId: appObjectId,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        status: 'SUCCESS',
        metadata: {
          provider: normalizedProvider,
          providerUserId,
          email: newAppUser.email,
        },
      });

      return {
        user: newAppUser as any,
        externalIdentity: newAppUser.identities[0] as any,
        isNewUser: true,
        isNewLink: false,
      };
    }

    // 1. Primary resolution: lookup existing ExternalIdentity by provider + providerUserId
    const existingIdentity = await ExternalIdentity.findOne({
      provider: normalizedProvider,
      providerUserId,
    });

    if (existingIdentity) {
      const user = await User.findById(existingIdentity.userId);

      if (!user) {
        throw new NotFoundError('Associated user account not found');
      }

      if (user.status === 'DEACTIVATED') {
        logger.warn(
          { userId: user._id, provider: normalizedProvider, providerUserId },
          '[IdentityResolutionService] Login rejected: User account is deactivated',
        );
        throw new ForbiddenError('Your account has been deactivated. Please contact support.');
      }

      if (user.status === 'SUSPENDED') {
        logger.warn(
          { userId: user._id, provider: normalizedProvider, providerUserId },
          '[IdentityResolutionService] Login rejected: User account is suspended',
        );
        throw new ForbiddenError('Your account has been suspended. Please contact support.');
      }

      // Update external profile data if updated
      let profileUpdated = false;
      if (profile.email && existingIdentity.providerEmail !== profile.email) {
        existingIdentity.providerEmail = profile.email;
        profileUpdated = true;
      }
      if (profile.rawProfile) {
        existingIdentity.profile = profile.rawProfile as Record<string, unknown>;
        profileUpdated = true;
      }
      if (profileUpdated) {
        await existingIdentity.save();
      }

      logger.info(
        { userId: user._id, provider: normalizedProvider, providerUserId },
        '[IdentityResolutionService] Existing external identity resolved',
      );

      return {
        user,
        externalIdentity: existingIdentity,
        isNewUser: false,
        isNewLink: false,
      };
    }

    // 2. Identity does not exist yet. Check if an existing Alethia user already possesses this email
    if (profile.email) {
      const normalizedEmail = profile.email.trim().toLowerCase();
      const existingUserByEmail = await User.findOne({ email: normalizedEmail });

      if (existingUserByEmail) {
        if (existingUserByEmail.status === 'DEACTIVATED' || existingUserByEmail.status === 'SUSPENDED') {
          throw new ForbiddenError(`Associated account is ${existingUserByEmail.status.toLowerCase()}`);
        }

        // WILD-011: Verified email allows automatic multi-provider canonical resolution
        if (profile.emailVerified) {
          logger.info(
            { email: normalizedEmail, provider: normalizedProvider, userId: existingUserByEmail._id },
            '[IdentityResolutionService] Linking verified external identity to existing user by email',
          );

          const linkedIdentity = await this.linkExternalIdentityToUser(
            existingUserByEmail._id,
            profile,
            ctx,
          );

          return {
            user: existingUserByEmail,
            externalIdentity: linkedIdentity,
            isNewUser: false,
            isNewLink: true,
          };
        }

        // Unverified email: Do NOT silently merge! (WILD-011 & WILD-013)
        logger.warn(
          {
            email: normalizedEmail,
            provider: normalizedProvider,
            providerUserId,
            existingUserId: existingUserByEmail._id,
          },
          '[IdentityResolutionService] Account collision with unverified email: Refusing automatic merge',
        );

        await AuditLog.create({
          eventId: crypto.randomUUID(),
          eventType: 'IDENTITY_CONFLICT_DETECTED',
          userId: existingUserByEmail._id,
          organizationId: ctx.organizationId as Types.ObjectId | undefined,
          applicationId: ctx.applicationId as Types.ObjectId | undefined,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          status: 'FAILURE',
          metadata: {
            provider: normalizedProvider,
            reason: 'UNVERIFIED_EMAIL_COLLISION',
          },
        });

        // Security requirement: Never silently merge accounts by unverified email
        throw new ConflictError(
          'An account with this email address already exists. Please authenticate using your primary credentials to link your external provider.',
          'ACCOUNT_LINKING_REQUIRED',
        );
      }
    }

    // 3. New User Provisioning: Create global Alethia User and attach ExternalIdentity
    const newUser = new User({
      email: profile.email ? profile.email.trim().toLowerCase() : undefined,
      firstName: profile.firstName,
      lastName: profile.lastName,
      displayName:
        profile.displayName ||
        [profile.firstName, profile.lastName].filter(Boolean).join(' ') ||
        profile.email,
      avatarUrl: profile.avatarUrl,
      emailVerified: Boolean(profile.emailVerified),
      status: 'ACTIVE',
    });

    await newUser.save();

    const newIdentity = new ExternalIdentity({
      userId: newUser._id,
      provider: normalizedProvider,
      providerUserId,
      providerEmail: profile.email ? profile.email.trim().toLowerCase() : undefined,
      profile: profile.rawProfile as Record<string, unknown>,
    });

    await newIdentity.save();

    // Audit logs
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'USER_REGISTERED',
      userId: newUser._id,
      organizationId: ctx.organizationId as Types.ObjectId | undefined,
      applicationId: ctx.applicationId as Types.ObjectId | undefined,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        method: normalizedProvider,
        email: newUser.email,
        emailVerified: newUser.emailVerified,
      },
    });

    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'EXTERNAL_IDENTITY_LINKED',
      userId: newUser._id,
      organizationId: ctx.organizationId as Types.ObjectId | undefined,
      applicationId: ctx.applicationId as Types.ObjectId | undefined,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: normalizedProvider,
        providerUserId,
      },
    });

    logger.info(
      { userId: newUser._id, provider: normalizedProvider, providerUserId },
      '[IdentityResolutionService] New user and external identity successfully provisioned',
    );

    return {
      user: newUser,
      externalIdentity: newIdentity,
      isNewUser: true,
      isNewLink: true,
    };
  }

  /**
   * Explicitly links an external identity to an already-authenticated Alethia user.
   */
  async linkExternalIdentityToUser(
    userId: string | Types.ObjectId,
    profile: ExternalIdentityProfile,
    ctx: RequestContext = {},
  ): Promise<ExternalIdentityDocument> {
    const logger = getLogger();
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;

    const user = await User.findById(userObjectId);
    if (!user || user.status === 'DEACTIVATED' || user.status === 'SUSPENDED') {
      throw new ForbiddenError('Cannot link external identity to inactive account');
    }

    const normalizedProvider = profile.provider.trim().toUpperCase();
    const providerUserId = profile.providerUserId.trim();

    // Check if this external identity is already linked to any user
    const existing = await ExternalIdentity.findOne({
      provider: normalizedProvider,
      providerUserId,
    });

    if (existing) {
      if (existing.userId.equals(userObjectId)) {
        return existing; // Already linked to this user
      }
      throw new ConflictError(
        'This external identity is already linked to another Alethia account.',
        'ACCOUNT_ALREADY_LINKED',
      );
    }

    const newIdentity = new ExternalIdentity({
      userId: userObjectId,
      provider: normalizedProvider,
      providerUserId,
      providerEmail: profile.email ? profile.email.trim().toLowerCase() : undefined,
      profile: profile.rawProfile as Record<string, unknown>,
    });

    await newIdentity.save();

    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'EXTERNAL_IDENTITY_LINKED',
      userId: userObjectId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: normalizedProvider,
        providerUserId,
      },
    });

    logger.info(
      { userId: userObjectId, provider: normalizedProvider, providerUserId },
      '[IdentityResolutionService] External identity explicitly linked to user account',
    );

    return newIdentity;
  }
}

export const identityResolutionService = new IdentityResolutionService();
