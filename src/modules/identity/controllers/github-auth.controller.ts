import { Request, Response, NextFunction } from 'express';
import { githubAuthService } from '../../providers/services/github-auth.service';

export class GithubAuthController {
  /**
   * GET/POST /api/v1/auth/github/authorize
   * Initiates GitHub authentication transaction and returns authorization URL.
   */
  async authorize(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const applicationId = (req.query.applicationId || req.body?.applicationId) as string;
      const oauthTransactionId = (req.query.oauthTransactionId || req.body?.oauthTransactionId) as string | undefined;
      const redirectUri = (req.query.redirectUri || req.body?.redirectUri) as string | undefined;

      const protocol = (req.headers['x-forwarded-proto'] || req.protocol || 'http') as string;
      const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000') as string;
      const callbackBaseUrl = `${protocol}://${host}`;

      const result = await githubAuthService.initiateGithubAuth({
        applicationId,
        oauthTransactionId,
        redirectUri,
        callbackBaseUrl,
      });

      // If client requests HTML and GET request, redirect directly to GitHub
      const prefersHtml = req.headers.accept?.includes('text/html') || req.accepts(['json', 'html']) === 'html';
      if (req.method === 'GET' && prefersHtml) {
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
   * GET /api/v1/auth/github/callback
   * GitHub OAuth callback endpoint.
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

      const result = await githubAuthService.handleGithubCallback({
        code,
        state,
        error,
        errorDescription,
        callbackBaseUrl,
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      // SSO cookie is removed to ensure application session isolation

      // If redirectUri exists and client is browser, redirect back
      const prefersHtml = req.headers.accept?.includes('text/html') || req.accepts(['json', 'html']) === 'html';
      if (result.redirectUri && prefersHtml) {
        return res.redirect(result.redirectUri);
      }

      res.status(200).json({
        status: 'success',
        message: 'GitHub authentication successful',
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

export const githubAuthController = new GithubAuthController();

