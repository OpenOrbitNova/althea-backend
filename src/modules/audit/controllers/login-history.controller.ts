import { Request, Response, NextFunction } from 'express';
import { loginHistoryService } from '../services/login-history.service';
import { AuthenticationError } from '../../../shared/errors';

export class LoginHistoryController {
  /**
   * ALE-BE-060: GET /api/v1/users/me/login-history
   */
  async getLoginHistory(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const userId = req.user?._id?.toString() || req.user?.id || req.session?.userId?.toString();
      if (!userId) {
        throw new AuthenticationError('Authentication required');
      }

      const page = req.query.page as string | undefined;
      const limit = req.query.limit as string | undefined;

      const result = await loginHistoryService.getLoginHistory(userId, { page, limit });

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

export const loginHistoryController = new LoginHistoryController();

