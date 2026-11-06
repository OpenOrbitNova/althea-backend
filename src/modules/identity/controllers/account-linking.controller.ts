import { Request, Response, NextFunction } from 'express';
import { accountLinkingService } from '../services/account-linking.service';
import { AuthenticationError, ValidationError } from '../../../shared/errors';

export class AccountLinkingController {
  async getIdentities(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user?.id;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const result = await accountLinkingService.getConnectedIdentities(userId);
      res.status(200).json({ status: 'success', data: result });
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
      const userId = req.user?.id;
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const { provider } = req.params;

      await accountLinkingService.unlinkProvider(userId, provider, {
        urc: req.headers['urc'] as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: `${provider.toUpperCase()} account successfully disconnected`,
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

