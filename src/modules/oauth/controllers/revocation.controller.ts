import { Request, Response, NextFunction } from 'express';
import { oauthRevocationService } from '../services/oauth-revocation.service';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { getLogger } from '../../../config';

export class RevocationController {
  /**
   * ALE-BE-058: OAuth 2.0 Revocation Endpoint (POST /oauth/revoke)
   * Complies with RFC 7009.
   */
  async revoke(req: Request, res: Response, _next: NextFunction): Promise<void> {
    const logger = getLogger();

    try {
      // 1. Extract params from request body (supports application/x-www-form-urlencoded and application/json)
      const body = req.body || {};
      let clientId = body.client_id;
      let clientSecret = body.client_secret;

      // 2. Support client authentication via HTTP Basic Authentication (RFC 6749 Section 2.3.1 / RFC 7009 Section 2.1)
      const authHeader = req.headers['authorization'];
      if (authHeader && authHeader.startsWith('Basic ')) {
        const credentials = Buffer.from(authHeader.slice(6), 'base64').toString('utf-8');
        const colonIndex = credentials.indexOf(':');
        if (colonIndex !== -1) {
          clientId = decodeURIComponent(credentials.slice(0, colonIndex));
          clientSecret = decodeURIComponent(credentials.slice(colonIndex + 1));
        } else {
          clientId = decodeURIComponent(credentials);
        }
      }

      // Fallback: check query params if not in body
      if (!clientId && req.query.client_id) {
        clientId = req.query.client_id as string;
      }
      if (!clientSecret && req.query.client_secret) {
        clientSecret = req.query.client_secret as string;
      }

      await oauthRevocationService.revokeToken(
        {
          token: body.token ?? (req.query.token as string),
          token_type_hint: body.token_type_hint ?? (req.query.token_type_hint as string),
          client_id: clientId,
          client_secret: clientSecret,
        },
        {
          urc: (req.urc || req.headers['urc']) as string,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      // RFC 7009 Section 2.2: The authorization server responds with HTTP status code 200
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(200).json({ status: 'success' });
    } catch (err: unknown) {
      if (err instanceof OAuthProtocolError) {
        logger.warn(
          { error: err.oauthError, description: err.errorDescription },
          '[RevocationController] OAuth protocol error',
        );
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        if (err.oauthError === 'invalid_client') {
          res.setHeader('WWW-Authenticate', 'Basic');
        }
        res.status(err.statusCode).json({
          error: err.oauthError,
          error_description: err.errorDescription,
        });
        return;
      }

      const message = err instanceof Error ? err.message : 'Token revocation failed';
      logger.error({ err }, '[RevocationController] Unexpected error during token revocation');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(400).json({
        error: 'invalid_request',
        error_description: message,
      });
    }
  }
}

export const revocationController = new RevocationController();

