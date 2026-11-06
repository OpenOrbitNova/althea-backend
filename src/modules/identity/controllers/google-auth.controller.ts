import { Request, Response, NextFunction } from 'express';
import { googleAuthService } from '../../providers/services/google-auth.service';

export class GoogleAuthController {
  /**
   * GET/POST /api/v1/auth/google/authorize
   * Initiates Google authentication transaction and returns authorization URL.
   */
  async authorize(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const applicationId = (req.query.applicationId || req.body?.applicationId) as string;
      const redirectUri = (req.query.redirectUri || req.body?.redirectUri) as string | undefined;

      const protocol = (req.headers['x-forwarded-proto'] || req.protocol || 'http') as string;
      const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000') as string;
      const callbackBaseUrl = `${protocol}://${host}`;

      const result = await googleAuthService.initiateGoogleAuth({
        applicationId,
        redirectUri,
        callbackBaseUrl,
      });

      // If client requests HTML and GET request, redirect directly to Google
      if (req.method === 'GET' && req.accepts('html') && !req.accepts('json')) {
        return res.redirect(result.authorizationUrl);
      }

      res.status(200).json({
        status: 'success',
        data: {
          authorizationUrl: result.authorizationUrl,
          state: result.state,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/auth/google/callback
   * Google OAuth 2.0 callback endpoint.
   */
  async callback(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const code = req.query.code as string | undefined;
      const state = req.query.state as string | undefined;
      const error = req.query.error as string | undefined;
      const errorDescription = req.query.error_description as string | undefined;

      const protocol = (req.headers['x-forwarded-proto'] || req.protocol || 'http') as string;
      const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000') as string;
      const callbackBaseUrl = `${protocol}://${host}`;

      const result = await googleAuthService.handleGoogleCallback({
        code,
        state,
        error,
        errorDescription,
        callbackBaseUrl,
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      // Set standard session cookie
      res.cookie('alethia_session', result.session.sessionId, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        expires: result.session.expiresAt,
      });

      // If original application redirectUri exists and client is browser, redirect back with session_id
      if (result.redirectUri && req.accepts('html') && !req.accepts('json')) {
        const dest = new URL(result.redirectUri);
        dest.searchParams.set('session_id', result.session.sessionId);
        return res.redirect(dest.toString());
      }

      res.status(200).json({
        status: 'success',
        message: 'Google authentication successful',
        data: {
          session: result.session,
          user: result.user,
          redirectUri: result.redirectUri,
        },
      });
    } catch (error) {
      next(error);
    }
  }
}

export const googleAuthController = new GoogleAuthController();

