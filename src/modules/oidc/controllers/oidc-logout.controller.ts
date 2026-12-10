import { Request, Response, NextFunction } from 'express';
import { oidcLogoutService, OidcLogoutParams } from '../services/oidc-logout.service';
import { OAuthProtocolError } from '../../oauth/errors/oauth-protocol.error';
import { extractSessionId } from '../../../middleware';
import { getConfig, getLogger } from '../../../config';

export class OidcLogoutController {
  /**
   * ALE-BE-059: OpenID Connect RP-Initiated Logout 1.0 (GET & POST /oidc/logout)
   */
  async logout(req: Request, res: Response, _next: NextFunction): Promise<void> {
    const logger = getLogger();

    try {
      const body = req.body || {};
      const query = req.query || {};

      const params: OidcLogoutParams = {
        id_token_hint: (body.id_token_hint ?? query.id_token_hint) as string | undefined,
        post_logout_redirect_uri: (body.post_logout_redirect_uri ?? query.post_logout_redirect_uri) as string | undefined,
        state: (body.state ?? query.state) as string | undefined,
        client_id: (body.client_id ?? query.client_id) as string | undefined,
        sessionId: extractSessionId(req) || undefined,
      };

      const result = await oidcLogoutService.logout(params, {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      // Clear cookies
      res.clearCookie('alethia_session');
      res.clearCookie('refreshToken');

      // If registered post_logout_redirect_uri was validated, redirect user agent
      if (result.redirectUrl) {
        return res.redirect(result.redirectUrl);
      }

      // If browser navigation requesting HTML, redirect to login page
      const prefersHtml = req.headers.accept?.includes('text/html') || req.accepts(['json', 'html']) === 'html';
      if (prefersHtml) {
        const authBaseUrl = getConfig().AUTH_BASE_URL || '';
        return res.redirect(`${authBaseUrl}/login?logged_out=true`);
      }

      // Default JSON response for API and non-HTML callers
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(200).json({
        status: 'success',
        message: 'Logged out successfully',
      });
    } catch (err: unknown) {
      if (err instanceof OAuthProtocolError) {
        logger.warn(
          { error: err.oauthError, description: err.errorDescription },
          '[OidcLogoutController] OIDC logout protocol error',
        );
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        res.status(err.statusCode).json({
          error: err.oauthError,
          error_description: err.errorDescription,
        });
        return;
      }

      const message = err instanceof Error ? err.message : 'Logout failed';
      logger.error({ err }, '[OidcLogoutController] Unexpected error during OIDC logout');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(400).json({
        error: 'invalid_request',
        error_description: message,
      });
    }
  }
}

export const oidcLogoutController = new OidcLogoutController();

