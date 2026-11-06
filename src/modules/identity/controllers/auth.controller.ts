import { Request, Response, NextFunction } from 'express';
import { authService } from '../services/auth.service';

export class AuthController {
  /**
   * POST /api/v1/auth/register
   */
  async register(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.register(req.body, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(201).json({
        status: 'success',
        message: 'User registered successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/auth/login
   */
  async login(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const result = await authService.login(req.body, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
        device:
          typeof req.headers['sec-ch-ua-platform'] === 'string'
            ? req.headers['sec-ch-ua-platform']
            : undefined,
      });

      // Set secure HTTP session cookie
      res.cookie('alethia_session', result.session.sessionId, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        expires: result.session.expiresAt,
      });

      res.setHeader('x-session-id', result.session.sessionId);

      res.status(200).json({
        status: 'success',
        message: 'Login successful',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/auth/me
   */
  async me(req: Request, res: Response): Promise<void> {
    const user = req.user!;
    const session = req.session!;

    res.status(200).json({
      status: 'success',
      data: {
        user: {
          id: user._id.toString(),
          email: user.email,
          username: user.username,
          firstName: user.firstName,
          lastName: user.lastName,
          displayName: user.displayName,
          status: user.status,
          emailVerified: user.emailVerified,
          createdAt: user.createdAt,
        },
        session: {
          sessionId: session.sessionId,
          expiresAt: session.expiresAt,
          lastActiveAt: session.lastActiveAt,
        },
      },
    });
  }

  /**
   * ALE-BE-057: POST /api/v1/auth/logout
   * Logs out current session, revokes refresh tokens, and clears authentication cookies.
   */
  async logout(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const sessionId =
        req.session?.sessionId ||
        (typeof req.headers['x-session-id'] === 'string' ? req.headers['x-session-id'] : undefined);

      if (typeof sessionId === 'string') {
        await authService.logout(sessionId, req.userId, {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        });
      }

      res.clearCookie('alethia_session');
      res.clearCookie('refreshToken');

      res.status(200).json({
        status: 'success',
        message: 'Logged out successfully',
      });
    } catch (error) {
      next(error);
    }
  }
}

export const authController = new AuthController();
