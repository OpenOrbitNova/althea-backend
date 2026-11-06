import { Request, Response, NextFunction } from 'express';
import { applicationService } from '../services/application.service';

export class ApplicationController {
  /**
   * POST /api/v1/organizations/:organizationId/applications
   */
  async create(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const result = await applicationService.createApplication(orgId, req.userId!, req.body, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(201).json({
        status: 'success',
        message: 'Application created successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/organizations/:organizationId/applications
   */
  async list(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const applications = await applicationService.listApplications(orgId);

      res.status(200).json({
        status: 'success',
        data: {
          applications,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/applications/:applicationId
   * (or GET /api/v1/organizations/:organizationId/applications/:applicationId)
   */
  async get(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const application = await applicationService.getApplicationById(applicationId, req.userId!);

      res.status(200).json({
        status: 'success',
        data: {
          application,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * PATCH /api/v1/applications/:applicationId
   * (or PATCH /api/v1/organizations/:organizationId/applications/:applicationId)
   */
  async update(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const application = await applicationService.updateApplication(
        applicationId,
        req.userId!,
        req.body,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: 'Application updated successfully',
        data: {
          application,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/applications/:applicationId
   * (or DELETE /api/v1/organizations/:organizationId/applications/:applicationId)
   */
  async delete(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      await applicationService.deleteApplication(applicationId, req.userId!, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Application deleted successfully',
      });
    } catch (error) {
      next(error);
    }
  }
}

export const applicationController = new ApplicationController();
