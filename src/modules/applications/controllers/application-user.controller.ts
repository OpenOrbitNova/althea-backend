import { Request, Response, NextFunction } from 'express';
import { applicationAccessService } from '../services/application-access.service';
import { Application } from '../models';
import { Organization, OrganizationMember } from '../../organizations/models';
import { ForbiddenError, NotFoundError, ValidationError } from '../../../shared/errors';

export class ApplicationUserController {
  private async checkAdminPermission(req: Request, applicationId: string) {
    const callerId = req.user?.id || req.user?._id?.toString() || req.session?.userId?.toString();
    if (!callerId) {
      throw new ForbiddenError('Authentication required');
    }

    const app = await Application.findById(applicationId);
    if (!app) {
      throw new NotFoundError('Application not found');
    }

    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      throw new ForbiddenError('Application belongs to an inactive or non-existent organization');
    }

    const isOwner = org.ownerId.toString() === callerId;
    const member = await OrganizationMember.findOne({
      organizationId: org._id,
      userId: callerId,
      status: 'ACTIVE',
      role: { $in: ['OWNER', 'ADMIN'] },
    });

    if (!isOwner && !member) {
      throw new ForbiddenError('Admin or Owner privileges required to manage application users');
    }

    return { app, org };
  }

  async list(req: Request, res: Response, next: NextFunction) {
    try {
      const { applicationId } = req.params;
      await this.checkAdminPermission(req, applicationId);

      const page = req.query.page ? parseInt(req.query.page as string, 10) : 1;
      const limit = req.query.limit ? parseInt(req.query.limit as string, 10) : 20;

      const result = await applicationAccessService.getApplicationUsers(applicationId, { page, limit });
      res.status(200).json({
        status: 'success',
        data: result.users,
        pagination: result.pagination,
      });
    } catch (err) {
      next(err);
    }
  }

  async get(req: Request, res: Response, next: NextFunction) {
    try {
      const { applicationId, userId } = req.params;
      await this.checkAdminPermission(req, applicationId);

      const user = await applicationAccessService.getApplicationUser(applicationId, userId);
      res.status(200).json({ status: 'success', data: { user } });
    } catch (err) {
      next(err);
    }
  }

  async grant(req: Request, res: Response, next: NextFunction) {
    try {
      const { applicationId } = req.params;
      const { userId, roles, metadata } = req.body;

      if (!userId) {
        throw new ValidationError('userId is required');
      }

      await this.checkAdminPermission(req, applicationId);

      const access = await applicationAccessService.grantAccess(
        applicationId,
        userId,
        { roles, metadata },
        {
          urc: req.headers['urc'] as string,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(201).json({ status: 'success', data: { access } });
    } catch (err) {
      next(err);
    }
  }

  async update(req: Request, res: Response, next: NextFunction) {
    try {
      const { applicationId, userId } = req.params;
      const { roles, metadata, status } = req.body;

      await this.checkAdminPermission(req, applicationId);

      const access = await applicationAccessService.updateApplicationUser(
        applicationId,
        userId,
        { roles, metadata, status },
        {
          urc: req.headers['urc'] as string,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({ status: 'success', data: { access } });
    } catch (err) {
      next(err);
    }
  }

  async revoke(req: Request, res: Response, next: NextFunction) {
    try {
      const { applicationId, userId } = req.params;
      await this.checkAdminPermission(req, applicationId);

      await applicationAccessService.revokeAccess(applicationId, userId, {
        urc: req.headers['urc'] as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({ status: 'success', message: 'Application access revoked' });
    } catch (err) {
      next(err);
    }
  }
}

export const applicationUserController = new ApplicationUserController();

