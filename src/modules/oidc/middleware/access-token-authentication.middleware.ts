import { Request, Response, NextFunction } from 'express';
import { accessTokenService } from '../../oauth/services/access-token.service';
import { getLogger } from '../../../config';
import { OidcPrincipal } from '../types/userinfo.types';

export async function authenticateAccessToken(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;

  if (!authHeader || typeof authHeader !== 'string') {
    res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Missing Authorization header"');
    res.status(401).json({
      error: 'invalid_token',
      error_description: 'Missing Authorization header with Bearer token',
    });
    return;
  }

  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match || !match[1].trim()) {
    res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Malformed Authorization header"');
    res.status(401).json({
      error: 'invalid_token',
      error_description: 'Malformed Authorization header. Format must be: Bearer <access_token>',
    });
    return;
  }

  const rawToken = match[1].trim();

  try {
    const payload = await accessTokenService.verifyAccessToken(rawToken);

    if (!payload.sub || typeof payload.sub !== 'string') {
      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Token missing valid subject (sub)"');
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Access token does not contain a valid subject claim',
      });
      return;
    }

    if (!payload.aud || typeof payload.aud !== 'string') {
      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Token missing audience (aud)"');
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Access token does not contain a valid audience claim',
      });
      return;
    }

    const scopes = payload.scope
      ? payload.scope.split(' ').map((s) => s.trim()).filter(Boolean)
      : [];

    const principal: OidcPrincipal = {
      userId: payload.sub,
      organizationId: payload.tenant_id,
      clientId: payload.aud,
      scopes,
      issuer: payload.iss,
      audience: payload.aud,
      jti: payload.jti,
    };

    req.oidcPrincipal = principal;
    next();
  } catch (err: unknown) {
    // SECURITY: Never log the raw token or secret material
    getLogger().warn(
      { err: err instanceof Error ? err.message : 'Token verification failed' },
      '[AccessTokenAuth] Access token validation rejected',
    );

    res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token", error_description="Invalid or expired access token"');
    res.status(401).json({
      error: 'invalid_token',
      error_description: 'Invalid or expired access token',
    });
  }
}

