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

  /**
   * GET /api/v1/applications/:applicationId/redirect-uris
   */
  async listRedirectUris(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const redirectUris = await applicationService.getRedirectUris(applicationId, req.userId!);

      res.status(200).json({
        status: 'success',
        data: {
          redirectUris,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/applications/:applicationId/redirect-uris
   */
  async addRedirectUri(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const redirectUri = await applicationService.addRedirectUri(
        applicationId,
        req.userId!,
        req.body,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(201).json({
        status: 'success',
        message: 'Redirect URI registered successfully',
        data: {
          redirectUri,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/applications/:applicationId/redirect-uris/:redirectUriId
   */
  async deleteRedirectUri(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, redirectUriId } = req.params;
      await applicationService.deleteRedirectUri(applicationId, redirectUriId, req.userId!, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Redirect URI deleted successfully',
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/applications/:applicationId/allowed-origins
   */
  async listAllowedOrigins(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const allowedOrigins = await applicationService.getAllowedOrigins(applicationId, req.userId!);

      res.status(200).json({
        status: 'success',
        data: {
          allowedOrigins,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/applications/:applicationId/allowed-origins
   */
  async addAllowedOrigin(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const allowedOrigin = await applicationService.addAllowedOrigin(
        applicationId,
        req.userId!,
        req.body,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(201).json({
        status: 'success',
        message: 'Allowed origin registered successfully',
        data: {
          allowedOrigin,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/applications/:applicationId/allowed-origins/:originId
   */
  async deleteAllowedOrigin(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, originId } = req.params;
      await applicationService.deleteAllowedOrigin(applicationId, originId, req.userId!, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Allowed origin deleted successfully',
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/applications/:applicationId/authentication
   */
  async getAuthentication(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const result = await applicationService.getAuthenticationMethods(applicationId, req.userId!);

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * PATCH /api/v1/applications/:applicationId/authentication
   */
  async updateAuthentication(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const result = await applicationService.updateAuthenticationMethods(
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
        message: 'Authentication methods updated successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-070: POST /api/v1/applications/:applicationId/credentials/rotate
   */
  async rotateSecret(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const result = await applicationService.rotateClientSecret(applicationId, callerId, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Client secret rotated successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-071: GET /api/v1/applications/:applicationId/integration
   */
  async getIntegration(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const result = await applicationService.getIntegrationMetadata(applicationId, callerId);

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-098: GET /api/v1/applications/:applicationId/access-policy
   */
  async getAccessPolicy(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const result = await applicationService.getAccessPolicy(applicationId, callerId);

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-098: PUT /api/v1/applications/:applicationId/access-policy
   */
  async updateAccessPolicy(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const ctx = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      const result = await applicationService.updateAccessPolicy(
        applicationId,
        callerId,
        req.body,
        ctx,
      );

      res.status(200).json({
        status: 'success',
        message: 'Application access policy updated successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-099: POST /api/v1/applications/:applicationId/invitations
   */
  async createInvitation(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const ctx = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      const result = await applicationService.createInvitation(
        applicationId,
        callerId,
        req.body,
        ctx,
      );

      res.status(201).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-099: GET /api/v1/applications/:applicationId/invitations
   */
  async listInvitations(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const result = await applicationService.listInvitations(applicationId, callerId);

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-099: DELETE /api/v1/applications/:applicationId/invitations/:invitationId
   */
  async revokeInvitation(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, invitationId } = req.params;
      const callerId = req.user?._id?.toString() || req.user?.id || req.userId!;
      const ctx = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      const result = await applicationService.revokeInvitation(
        applicationId,
        invitationId,
        callerId,
        ctx,
      );

      res.status(200).json({
        status: 'success',
        message: 'Invitation revoked successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }
}

export const applicationController = new ApplicationController();

