import { Request, Response, NextFunction } from 'express';
import { organizationService } from '../services/organization.service';

export class OrganizationController {
  /**
   * POST /api/v1/organizations
   */
  async create(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await organizationService.createOrganization(req.userId!, req.body, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(201).json({
        status: 'success',
        message: 'Organization created successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/organizations
   */
  async list(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await organizationService.getUserOrganizations(req.userId!);

      res.status(200).json({
        status: 'success',
        data: {
          organizations: result,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/organizations/:idOrSlug
   */
  async get(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await organizationService.getOrganizationByIdOrSlug(
        req.userId!,
        req.params.idOrSlug,
      );

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * PATCH /api/v1/organizations/:idOrSlug
   */
  async update(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await organizationService.updateOrganization(
        req.userId!,
        req.params.idOrSlug,
        req.body,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: 'Organization updated successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/organizations/:idOrSlug
   */
  async delete(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await organizationService.deleteOrganization(
        req.userId!,
        req.params.idOrSlug,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: result.message,
      });
    } catch (error) {
      next(error);
    }
  }
}

export const organizationController = new OrganizationController();

