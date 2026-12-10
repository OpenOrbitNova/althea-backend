/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { Types } from 'mongoose';
import { User } from '../modules/identity/models';
import {
  Organization,
  OrganizationMember,
  OrganizationDocument,
  OrganizationMemberDocument,
  OrganizationRole,
} from '../modules/organizations/models';
import { Application, ApplicationDocument } from '../modules/applications/models';
import { AuthenticationError, ForbiddenError, NotFoundError } from '../shared/errors';

declare global {
  namespace Express {
    interface Request {
      organization?: OrganizationDocument;
      membership?: OrganizationMemberDocument;
      organizationMember?: OrganizationMemberDocument;
      application?: ApplicationDocument;
    }
  }
}

/**
 * ALE-BE-069: Reusable Authorization Middleware.
 * Enforces server-side authorization checks and tenant isolation.
 */

/**
 * Verifies that the caller represents an active authenticated user.
 */
export function requireUser() {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const userId = req.user?._id?.toString() || req.userId || req.principal?.userId;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      if (!req.user) {
        const user = await User.findById(userId);
        if (!user) {
          throw new AuthenticationError('User not found');
        }
        if (user.status !== 'ACTIVE') {
          throw new ForbiddenError('User account is suspended or inactive');
        }
        req.user = user;
      } else if (req.user.status !== 'ACTIVE') {
        throw new ForbiddenError('User account is suspended or inactive');
      }

      next();
    } catch (err) {
      next(err);
    }
  };
}

/**
 * Verifies that the authenticated user is an active member of the specified organization.
 */
export function requireOrganizationMember(paramName = 'organizationId') {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const userId = req.user?._id?.toString() || req.userId || req.principal?.userId;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const orgIdentifier =
        req.params[paramName] || (req.body && req.body[paramName]) || req.query[paramName];
      if (!orgIdentifier || typeof orgIdentifier !== 'string') {
        throw new NotFoundError('Organization identifier is required');
      }

      const isObjectId = Types.ObjectId.isValid(orgIdentifier);
      const query = isObjectId
        ? { $or: [{ _id: new Types.ObjectId(orgIdentifier) }, { slug: orgIdentifier }] }
        : { slug: orgIdentifier };

      const org = await Organization.findOne({
        ...query,
        status: { $ne: 'DEACTIVATED' },
      });

      if (!org) {
        throw new NotFoundError('Organization not found');
      }

      const member = await OrganizationMember.findOne({
        organizationId: org._id,
        userId: new Types.ObjectId(userId),
      });

      if (!member) {
        throw new ForbiddenError('You do not have access to this organization');
      }

      req.organization = org;
      req.membership = member;
      req.organizationMember = member;
      next();
    } catch (err) {
      next(err);
    }
  };
}

/**
 * Verifies that the authenticated user holds one of the required roles in the organization.
 */
export function requireOrganizationRole(
  allowedRoles: OrganizationRole[],
  paramName = 'organizationId',
) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // Run requireOrganizationMember first if not yet attached
    if (!req.organization || !req.membership) {
      const memberMiddleware = requireOrganizationMember(paramName);
      return memberMiddleware(req, res, (err?: unknown) => {
        if (err) return next(err);
        checkRole(req, next);
      });
    }

    checkRole(req, next);
  };

  function checkRole(req: Request, next: NextFunction) {
    if (!req.membership || !allowedRoles.includes(req.membership.role)) {
      return next(
        new ForbiddenError(
          `Insufficient organization permissions. Required: ${allowedRoles.join(', ')}`,
        ),
      );
    }
    next();
  }
}

/**
 * Verifies that the application exists and belongs to an organization where the caller has access.
 */
export function requireApplicationAccess(paramName = 'applicationId') {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const userId = req.user?._id?.toString() || req.userId || req.principal?.userId;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const appId =
        req.params[paramName] || (req.body && req.body[paramName]) || req.query[paramName];
      if (!appId || typeof appId !== 'string' || !Types.ObjectId.isValid(appId)) {
        throw new NotFoundError('Application not found');
      }

      const app = await Application.findOne({
        _id: new Types.ObjectId(appId),
        status: { $ne: 'DEACTIVATED' },
      });

      if (!app) {
        throw new NotFoundError('Application not found');
      }

      // Check organization membership
      const member = await OrganizationMember.findOne({
        organizationId: app.organizationId,
        userId: new Types.ObjectId(userId),
      });

      if (!member) {
        throw new ForbiddenError('You do not have access to this application');
      }

      req.application = app;
      req.membership = member;
      next();
    } catch (err) {
      next(err);
    }
  };
}
