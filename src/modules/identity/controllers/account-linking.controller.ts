import { Request, Response, NextFunction } from 'express';
import { accountLinkingService } from '../services/account-linking.service';
import { AuthenticationError, ValidationError } from '../../../shared/errors';

export class AccountLinkingController {
  async getIdentities(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user?.id || req.user?._id?.toString() || req.session?.userId?.toString();
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const result = await accountLinkingService.getConnectedIdentities(userId);
      res.status(200).json({
        status: 'success',
        data: result.providers.map((p) => ({
          id: p.id,
          provider: p.provider,
          email: p.providerEmail,
          connectedAt: p.linkedAt,
          lastUsedAt: p.lastUsedAt || p.linkedAt,
        })),
        hasPassword: result.hasPassword,
      });
    } catch (err) {
      next(err);
    }
  }

  async linkProvider(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user?.id;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const { provider } = req.params;
      const { providerUserId, email, emailVerified, rawProfile } = req.body;

      if (!providerUserId) {
        throw new ValidationError('providerUserId is required');
      }

      const identity = await accountLinkingService.linkProvider(
        userId,
        {
          provider,
          providerUserId,
          email,
          emailVerified: Boolean(emailVerified),
          rawProfile,
        },
        {
          urc: req.headers['urc'] as string,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(201).json({
        status: 'success',
        message: 'External identity successfully connected',
        data: {
          identity: {
            id: identity._id.toString(),
            provider: identity.provider,
            providerEmail: identity.providerEmail,
          },
        },
      });
    } catch (err) {
      next(err);
    }
  }

  async unlinkProvider(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user?.id || req.user?._id?.toString() || req.session?.userId?.toString();
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const identityId = req.params.identityId || req.params.provider;

      await accountLinkingService.unlinkProvider(userId, identityId, {
        urc: req.headers['urc'] as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Account identity successfully disconnected',
      });
    } catch (err) {
      next(err);
    }
  }

  async getDuplicates(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user?.id;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const result = await accountLinkingService.findPotentialDuplicates(userId);
      res.status(200).json({ status: 'success', data: result });
    } catch (err) {
      next(err);
    }
  }
}

export const accountLinkingController = new AccountLinkingController();

