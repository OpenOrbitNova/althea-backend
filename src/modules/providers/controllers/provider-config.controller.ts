import { Request, Response, NextFunction } from 'express';
import { providerConfigService } from '../services/provider-config.service';

export class ProviderConfigController {
  /**
   * GET /api/v1/applications/:applicationId/providers
   */
  async list(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId } = req.params;
      const providers = await providerConfigService.listConfigs(applicationId, req.userId!);

      res.status(200).json({
        status: 'success',
        data: {
          providers,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/applications/:applicationId/providers/:provider
   */
  async get(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, provider } = req.params;
      const providerConfig = await providerConfigService.getConfig(
        applicationId,
        provider,
        req.userId!,
      );

      res.status(200).json({
        status: 'success',
        data: {
          provider: providerConfig,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * PUT /api/v1/applications/:applicationId/providers/:provider
   */
  async save(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, provider } = req.params;
      const providerConfig = await providerConfigService.saveConfig(
        applicationId,
        provider,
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
        message: 'Provider configuration saved successfully',
        data: {
          provider: providerConfig,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/applications/:applicationId/providers/:provider
   */
  async delete(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { applicationId, provider } = req.params;
      const result = await providerConfigService.deleteConfig(
        applicationId,
        provider,
        req.userId!,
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

export const providerConfigController = new ProviderConfigController();

