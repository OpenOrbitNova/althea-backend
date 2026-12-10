/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { accessTokenService } from '../modules/oauth/services/access-token.service';
import { AuthenticationError } from '../shared/errors';
import { getLogger } from '../config';

export interface AuthenticatedPrincipal {
  userId: string;
  organizationId?: string;
  clientId: string;
  scopes: string[];
  issuer?: string;
  audience?: string;
  jti?: string;
}

declare global {
  namespace Express {
    interface Request {
      principal?: AuthenticatedPrincipal;
    }
  }
}

/**
 * ALE-BE-068: Centralized Authentication Middleware.
 * Authenticates API requests using Alethia-issued cryptographically signed JWT access tokens.
 * Verifies signature, issuer, audience, expiration, and required claims.
 */
export async function authenticateRequest(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;

  if (!authHeader || typeof authHeader !== 'string') {
    return next(new AuthenticationError('Missing Authorization header with Bearer token'));
  }

  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match || !match[1].trim()) {
    return next(
      new AuthenticationError('Malformed Authorization header. Format must be: Bearer <access_token>'),
    );
  }

  const rawToken = match[1].trim();

  try {
    const payload = await accessTokenService.verifyAccessToken(rawToken);

    if (!payload.sub || typeof payload.sub !== 'string') {
      return next(new AuthenticationError('Access token does not contain a valid subject claim'));
    }

    if (!payload.aud || typeof payload.aud !== 'string') {
      return next(new AuthenticationError('Access token does not contain a valid audience claim'));
    }

    const scopes = payload.scope
      ? payload.scope.split(' ').map((s) => s.trim()).filter(Boolean)
      : [];

    const principal: AuthenticatedPrincipal = {
      userId: payload.sub,
      organizationId: payload.tenant_id,
      clientId: payload.aud,
      scopes,
      issuer: payload.iss,
      audience: payload.aud,
      jti: payload.jti,
    };

    req.principal = principal;
    req.userId = payload.sub;

    next();
  } catch (err: unknown) {
    const logger = getLogger();
    logger.debug({ err }, 'Access token verification failed');
    const msg = err instanceof Error ? err.message : 'Invalid or expired access token';
    next(new AuthenticationError(msg));
  }
}
