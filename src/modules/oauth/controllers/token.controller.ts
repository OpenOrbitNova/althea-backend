import { Request, Response, NextFunction } from 'express';
import { oauthTokenService } from '../services/oauth-token.service';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { TokenRequestParams } from '../types/token.types';
import { getLogger } from '../../../config';

export class TokenController {
  /**
   * ALE-BE-039: OAuth 2.0 / OIDC Token Endpoint (POST /oauth/token)
   */
  async exchange(req: Request, res: Response, _next: NextFunction): Promise<void> {
    const logger = getLogger();

    try {
      // 1. Extract params from request body (supports application/x-www-form-urlencoded and application/json)
      const body = req.body || {};
      const params: TokenRequestParams = {
        grant_type: body.grant_type,
        code: body.code,
        redirect_uri: body.redirect_uri,
        client_id: body.client_id,
        code_verifier: body.code_verifier,
        refresh_token: body.refresh_token,
        scope: body.scope,
        client_secret: body.client_secret,
      };

      // 2. Support client_id & client_secret via HTTP Basic Authentication (RFC 6749 Section 2.3.1)
      const authHeader = req.headers['authorization'];
      if (authHeader && authHeader.startsWith('Basic ')) {
        const credentials = Buffer.from(authHeader.slice(6), 'base64').toString('utf-8');
        const colonIdx = credentials.indexOf(':');
        if (colonIdx !== -1) {
          const clientId = credentials.slice(0, colonIdx);
          const clientSecret = credentials.slice(colonIdx + 1);
          if (clientId && !params.client_id) {
            params.client_id = clientId;
          }
          if (clientSecret && !params.client_secret) {
            params.client_secret = clientSecret;
          }
        }
      }

      // Fallback: check query params if not in body
      if (!params.client_id && req.query.client_id) {
        params.client_id = req.query.client_id as string;
      }
      if (!params.grant_type && req.query.grant_type) {
        params.grant_type = req.query.grant_type as string;
      }
      if (!params.code && req.query.code) {
        params.code = req.query.code as string;
      }
      if (!params.redirect_uri && req.query.redirect_uri) {
        params.redirect_uri = req.query.redirect_uri as string;
      }
      if (!params.refresh_token && req.query.refresh_token) {
        params.refresh_token = req.query.refresh_token as string;
      }

      const result = await oauthTokenService.exchangeToken(params, {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      // 3. RFC 6749 Section 5.1: Successful Token Response
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(200).json(result);
    } catch (err: unknown) {
      if (err instanceof OAuthProtocolError) {
        logger.warn(
          { error: err.oauthError, description: err.errorDescription },
          '[TokenController] OAuth protocol error',
        );
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        res.status(err.statusCode).json({
          error: err.oauthError,
          error_description: err.errorDescription,
        });
        return;
      }

      // If generic error, wrap into standard OAuth error response
      const message = err instanceof Error ? err.message : 'Token exchange failed';
      logger.error({ err }, '[TokenController] Unexpected error during token exchange');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(400).json({
        error: 'invalid_request',
        error_description: message,
      });
    }
  }
}

export const tokenController = new TokenController();
