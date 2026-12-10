/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { Types } from 'mongoose';
import {
  Organization,
  OrganizationDocument,
  OrganizationMember,
  OrganizationMemberDocument,
  OrganizationRole,
} from '../../organizations/models';
import { AuthenticationError, AuthorizationError, NotFoundError } from '../../../shared/errors';
import { OrganizationPermission, hasPermission } from '../permissions';

declare global {
  namespace Express {
    interface Request {
      organization?: OrganizationDocument;
      organizationMember?: OrganizationMemberDocument;
    }
  }
}
/* eslint-enable @typescript-eslint/no-namespace */

export async function resolveOrganizationMembership(
  req: Request,
  paramName?: string,
): Promise<{ organization: OrganizationDocument; membership: OrganizationMemberDocument }> {
  if (!req.userId) {
    throw new AuthenticationError('Authentication required');
  }

  if (req.organization && req.organizationMember) {
    return { organization: req.organization, membership: req.organizationMember };
  }

  const rawParam =
    (paramName && req.params[paramName]) ||
    req.params.organizationId ||
    req.params.idOrSlug;

  if (!rawParam) {
    throw new NotFoundError('Organization identifier not provided');
  }

  const isObjectId = Types.ObjectId.isValid(rawParam);
  const query = isObjectId ? { $or: [{ _id: rawParam }, { slug: rawParam }] } : { slug: rawParam };

  const organization = await Organization.findOne({
    ...query,
    status: { $ne: 'DEACTIVATED' },
  });

  if (!organization) {
    throw new NotFoundError('Organization not found');
  }

  const userObjectId = new Types.ObjectId(req.userId);
  const membership = await OrganizationMember.findOne({
    organizationId: organization._id,
    userId: userObjectId,
  });

  if (!membership) {
    throw new AuthorizationError('You do not have access to this organization');
  }

  req.organization = organization;
  req.organizationMember = membership;

  return { organization, membership };
}

export function requireOrganizationMember(paramName?: string) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      await resolveOrganizationMembership(req, paramName);
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function requireOrganizationRole(
  allowedRoles: readonly OrganizationRole[] | OrganizationRole[],
  paramName?: string,
) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const { membership } = await resolveOrganizationMembership(req, paramName);
      if (!allowedRoles.includes(membership.role)) {
        throw new AuthorizationError('Insufficient permissions for this operation');
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function requireOrganizationPermission(
  permission: OrganizationPermission,
  paramName?: string,
) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const { membership } = await resolveOrganizationMembership(req, paramName);
      if (!hasPermission(membership.role, permission)) {
        throw new AuthorizationError('Insufficient permissions for this operation');
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

