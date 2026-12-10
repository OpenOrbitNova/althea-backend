import { Types } from 'mongoose';
import { Application, ApplicationDocument } from '../models/application.model';
import {
  ApplicationAccess,
  ApplicationAccessDocument,
} from '../models/application-access.model';
import {
  ApplicationInvitation,
} from '../models/application-invitation.model';
import { Organization } from '../../organizations/models';
import { User } from '../../identity/models';
import { domainPolicyService } from './domain-policy.service';
import { auditService } from '../../audit/services/audit.service';
import { RequestContext } from '../../providers/types';

export type AuthorizationDecision =
  | 'ALLOW'
  | 'PROVISION'
  | 'DENY'
  | 'INVITATION_REQUIRED'
  | 'DOMAIN_NOT_ALLOWED'
  | 'APPLICATION_DISABLED'
  | 'USER_SUSPENDED'
  | 'USER_REVOKED';

export interface AuthorizeUserParams {
  userId: string | Types.ObjectId;
  applicationId: string | Types.ObjectId;
  email?: string;
  invitationToken?: string;
  ctx?: RequestContext;
}

export interface AuthorizeUserResult {
  decision: AuthorizationDecision;
  allowed: boolean;
  applicationAccess?: ApplicationAccessDocument;
  application?: ApplicationDocument;
  message?: string;
}

/**
 * ALE-BE-095: Centralized Application Authorization Decision Engine.
 * Evaluates tenant isolation, application status, user status, application membership,
 * and access policy (PUBLIC, INVITE_ONLY, DOMAIN_RESTRICTED) before permitting application access.
 */
export class ApplicationAuthorizationService {
  public async evaluateAndAuthorize(params: AuthorizeUserParams): Promise<AuthorizeUserResult> {
    const userObjectId = new Types.ObjectId(params.userId);
    const appObjectId = new Types.ObjectId(params.applicationId);
    const ctx = params.ctx || {};

    // 1. Validate Application
    const app = await Application.findById(appObjectId);
    if (!app || app.status !== 'ACTIVE') {
      return {
        decision: 'APPLICATION_DISABLED',
        allowed: false,
        message: 'Application is inactive or does not exist',
      };
    }

    // 2. Validate Organization
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      return {
        decision: 'APPLICATION_DISABLED',
        allowed: false,
        message: 'Application organization is inactive',
      };
    }

    // 3. Validate User
    const user = await User.findById(userObjectId);
    if (!user || user.status !== 'ACTIVE') {
      await auditService.record({
        eventType: 'APPLICATION_USER_ACCESS_DENIED',
        category: 'SECURITY',
        severity: 'HIGH',
        status: 'FAILURE',
        organizationId: org._id,
        applicationId: app._id,
        userId: userObjectId,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'USER_SUSPENDED', userStatus: user?.status },
      });
      return {
        decision: 'USER_SUSPENDED',
        allowed: false,
        message: 'User account is suspended or inactive',
      };
    }

    const email = (user.email || params.email || '').toLowerCase();

    // 4. Check existing ApplicationAccess / ApplicationUser record
    const existingAccess = await ApplicationAccess.findOne({
      applicationId: app._id,
      userId: user._id,
    });

    if (existingAccess) {
      if (existingAccess.status === 'ACTIVE') {
        existingAccess.lastLoginAt = new Date();
        await existingAccess.save();

        await auditService.record({
          eventType: 'APPLICATION_USER_LOGIN',
          category: 'APPLICATIONS',
          severity: 'LOW',
          status: 'SUCCESS',
          organizationId: org._id,
          applicationId: app._id,
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { clientId: app.clientId },
        });

        return {
          decision: 'ALLOW',
          allowed: true,
          applicationAccess: existingAccess,
          application: app,
        };
      }

      if (existingAccess.status === 'SUSPENDED') {
        await auditService.record({
          eventType: 'APPLICATION_USER_ACCESS_DENIED',
          category: 'SECURITY',
          severity: 'HIGH',
          status: 'FAILURE',
          organizationId: org._id,
          applicationId: app._id,
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { reason: 'USER_SUSPENDED' },
        });
        return {
          decision: 'USER_SUSPENDED',
          allowed: false,
          message: 'Your application access is suspended',
        };
      }

      if (existingAccess.status === 'REVOKED') {
        await auditService.record({
          eventType: 'APPLICATION_USER_ACCESS_DENIED',
          category: 'SECURITY',
          severity: 'HIGH',
          status: 'FAILURE',
          organizationId: org._id,
          applicationId: app._id,
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { reason: 'USER_REVOKED' },
        });
        return {
          decision: 'USER_REVOKED',
          allowed: false,
          message: 'Your application access has been revoked',
        };
      }
    }

    // 5. Evaluate Application Access Policy (First-time user onboarding)
    const policy = app.accessPolicy || { type: 'PUBLIC', allowedDomains: [] };

    // Scenario A: PUBLIC Access Policy
    if (policy.type === 'PUBLIC') {
      const newAccess = await this.provisionApplicationUser({
        applicationId: app._id,
        organizationId: org._id,
        userId: user._id,
        ctx,
      });

      return {
        decision: 'PROVISION',
        allowed: true,
        applicationAccess: newAccess,
        application: app,
      };
    }

    // Scenario B: INVITE_ONLY Access Policy
    if (policy.type === 'INVITE_ONLY') {
      const invitationQuery: Record<string, unknown> = {
        applicationId: app._id,
        email,
        status: 'PENDING',
        expiresAt: { $gt: new Date() },
      };

      if (params.invitationToken) {
        invitationQuery.token = params.invitationToken;
      }

      const invitation = await ApplicationInvitation.findOne(invitationQuery);

      if (invitation) {
        // Accept invitation
        invitation.status = 'ACCEPTED';
        invitation.acceptedAt = new Date();
        await invitation.save();

        await auditService.record({
          eventType: 'APPLICATION_INVITATION_ACCEPTED',
          category: 'APPLICATIONS',
          severity: 'LOW',
          status: 'SUCCESS',
          organizationId: org._id,
          applicationId: app._id,
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { email, invitationId: invitation._id },
        });

        const newAccess = await this.provisionApplicationUser({
          applicationId: app._id,
          organizationId: org._id,
          userId: user._id,
          ctx,
        });

        return {
          decision: 'ALLOW',
          allowed: true,
          applicationAccess: newAccess,
          application: app,
        };
      }

      // Invitation not found or expired
      await auditService.record({
        eventType: 'APPLICATION_USER_ACCESS_DENIED',
        category: 'SECURITY',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: org._id,
        applicationId: app._id,
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'INVITATION_REQUIRED', email },
      });

      return {
        decision: 'INVITATION_REQUIRED',
        allowed: false,
        message: 'This application is invite-only. A valid invitation is required.',
      };
    }

    // Scenario C: DOMAIN_RESTRICTED Access Policy
    if (policy.type === 'DOMAIN_RESTRICTED') {
      const isAllowed = domainPolicyService.isEmailAllowed(email, policy.allowedDomains || []);

      if (isAllowed) {
        await auditService.record({
          eventType: 'APPLICATION_DOMAIN_ALLOWED',
          category: 'APPLICATIONS',
          severity: 'LOW',
          status: 'SUCCESS',
          organizationId: org._id,
          applicationId: app._id,
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { email, domain: domainPolicyService.extractDomain(email) },
        });

        const newAccess = await this.provisionApplicationUser({
          applicationId: app._id,
          organizationId: org._id,
          userId: user._id,
          ctx,
        });

        return {
          decision: 'ALLOW',
          allowed: true,
          applicationAccess: newAccess,
          application: app,
        };
      }

      // Domain rejected
      await auditService.record({
        eventType: 'APPLICATION_DOMAIN_REJECTED',
        category: 'SECURITY',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: org._id,
        applicationId: app._id,
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: {
          email,
          domain: domainPolicyService.extractDomain(email),
          allowedDomains: policy.allowedDomains,
        },
      });

      await auditService.record({
        eventType: 'APPLICATION_USER_ACCESS_DENIED',
        category: 'SECURITY',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: org._id,
        applicationId: app._id,
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'DOMAIN_NOT_ALLOWED', email },
      });

      return {
        decision: 'DOMAIN_NOT_ALLOWED',
        allowed: false,
        message: 'Your email domain is not authorized to access this application.',
      };
    }

    return {
      decision: 'DENY',
      allowed: false,
      message: 'Access policy denied authorization',
    };
  }

  /**
   * Idempotently provisions an ApplicationAccess record for a newly onboarded user.
   */
  private async provisionApplicationUser(params: {
    applicationId: Types.ObjectId;
    organizationId: Types.ObjectId;
    userId: Types.ObjectId;
    ctx: RequestContext;
  }): Promise<ApplicationAccessDocument> {
    const access = await ApplicationAccess.findOneAndUpdate(
      {
        applicationId: params.applicationId,
        userId: params.userId,
      },
      {
        $setOnInsert: {
          organizationId: params.organizationId,
          roles: ['user'],
        },
        $set: {
          status: 'ACTIVE',
          lastLoginAt: new Date(),
        },
      },
      {
        upsert: true,
        new: true,
      },
    );

    await auditService.record({
      eventType: 'APPLICATION_USER_PROVISIONED',
      category: 'APPLICATIONS',
      severity: 'LOW',
      status: 'SUCCESS',
      organizationId: params.organizationId,
      applicationId: params.applicationId,
      userId: params.userId,
      urc: params.ctx.urc,
      ipAddress: params.ctx.ipAddress,
      userAgent: params.ctx.userAgent,
    });

    await auditService.record({
      eventType: 'APPLICATION_USER_LOGIN',
      category: 'APPLICATIONS',
      severity: 'LOW',
      status: 'SUCCESS',
      organizationId: params.organizationId,
      applicationId: params.applicationId,
      userId: params.userId,
      urc: params.ctx.urc,
      ipAddress: params.ctx.ipAddress,
      userAgent: params.ctx.userAgent,
    });

    return access;
  }
}

export const applicationAuthorizationService = new ApplicationAuthorizationService();

