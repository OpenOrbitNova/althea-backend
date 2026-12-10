import { Request, Response } from 'express';
import { userInfoService, UserInfoService } from '../services/userinfo.service';
import { OAuthProtocolError } from '../../oauth/errors/oauth-protocol.error';

export class UserInfoController {
  constructor(private readonly service: UserInfoService = userInfoService) {}

  /**
   * ALE-BE-046: Serves the OpenID Connect UserInfo endpoint.
   * Extracts user identity strictly from the verified access token's principal.
   */
  async getUserInfo(req: Request, res: Response): Promise<void> {
    const principal = req.oidcPrincipal;

    if (!principal) {
      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Unauthorized principal"');
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Valid access token is required to access UserInfo',
      });
      return;
    }

    try {
      const claims = await this.service.getUserInfo(principal);

      // OIDC Core 1.0 Section 5.3.3: UserInfo response must not be cached
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(200).json(claims);
    } catch (err: unknown) {
      if (err instanceof OAuthProtocolError) {
        res.setHeader(
          'WWW-Authenticate',
          `Bearer error="${err.oauthError}", error_description="${err.errorDescription}"`,
        );
        res.status(401).json({
          error: err.oauthError,
          error_description: err.errorDescription,
        });
        return;
      }

      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Internal error loading user claims"');
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Failed to retrieve authenticated user info',
      });
    }
  }
}

export const userInfoController = new UserInfoController();

