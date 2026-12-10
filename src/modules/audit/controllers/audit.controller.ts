import { Request, Response, NextFunction } from 'express';
import { Types } from 'mongoose';
import { auditService } from '../services/audit.service';
import { Organization, OrganizationMember } from '../../organizations/models';
import { AuthenticationError, ForbiddenError, NotFoundError } from '../../../shared/errors';

export class AuditController {
  /**
   * ALE-BE-064: GET /api/v1/organizations/:organizationId/audit-logs
   * Retrieve paginated and filtered audit events for an organization.
   * Enforces server-side tenant isolation and organization membership.
   */
  async getOrganizationAuditLogs(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId;
      if (!callerId) {
        throw new AuthenticationError('Authentication required');
      }

      const { organizationId } = req.params;
      if (!organizationId) {
        throw new NotFoundError('Organization not found');
      }

      const isObjectId = Types.ObjectId.isValid(organizationId);
      const query = isObjectId
        ? { $or: [{ _id: new Types.ObjectId(organizationId) }, { slug: organizationId }] }
        : { slug: organizationId };

      const org = await Organization.findOne({
        ...query,
        status: { $ne: 'DEACTIVATED' },
      });

      if (!org) {
        throw new NotFoundError('Organization not found');
      }

      // Verify membership (OWNER, ADMIN, MEMBER, or VIEWER)
      const userObjectId = new Types.ObjectId(callerId);
      const membership = await OrganizationMember.findOne({
        organizationId: org._id,
        userId: userObjectId,
      });

      if (!membership) {
        throw new ForbiddenError('You do not have access to this organization');
      }

      const {
        applicationId,
        userId,
        event,
        category,
        severity,
        status,
        startDate,
        endDate,
        page,
        limit,
      } = req.query as Record<string, string | undefined>;

      const result = await auditService.getOrganizationAuditLogs(org._id, {
        applicationId,
        userId,
        event,
        category,
        severity,
        status,
        startDate,
        endDate,
        page,
        limit,
      });

      res.status(200).json({
        status: 'success',
        data: result.data,
        pagination: result.pagination,
      });
    } catch (err) {
      next(err);
    }
  }
}

export const auditController = new AuditController();

