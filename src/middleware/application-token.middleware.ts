/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { accessTokenService, DecodedApplicationToken } from '../modules/oauth/services/access-token.service';
import { Application } from '../modules/applications/models';
import { Organization } from '../modules/organizations/models';
import { AuthenticationError, ForbiddenError } from '../shared/errors';

export interface ApplicationPrincipal {
  applicationId: string;
  organizationId: string;
  clientId: string;
  scopes: string[];
}

declare global {
  namespace Express {
    interface Request {
      applicationPrincipal?: ApplicationPrincipal;
      applicationTokenPayload?: DecodedApplicationToken;
    }
  }
}

/**
 * ALE-BE-086: Application Access Token Authentication Middleware.
 * Validates cryptographically signed application access tokens issued via client_credentials.
 * Strictly prevents token confusion: user tokens cannot substitute for application tokens.
 */
export async function authenticateApplicationToken(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new AuthenticationError('Application authorization token required');
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
      throw new AuthenticationError('Application authorization token required');
    }

    // 1. Centralized verification of signature, issuer, audience, and token_type='application'
    let decoded: DecodedApplicationToken;
    try {
      decoded = await accessTokenService.verifyApplicationToken(token);
    } catch (tokenErr: unknown) {
      const msg = tokenErr instanceof Error ? tokenErr.message : 'Invalid or expired application access token';
      throw new AuthenticationError(msg);
    }

    // 2. Load application and enforce ACTIVE status
    const app = await Application.findById(decoded.sub);
    if (!app || app.status !== 'ACTIVE') {
      throw new ForbiddenError('Application is inactive or not found');
    }

    // 3. Load tenant organization and enforce ACTIVE status
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      throw new ForbiddenError('Organization is inactive or not found');
    }

    // 4. Attach application principal to request context
    req.applicationPrincipal = {
      applicationId: app._id.toString(),
      organizationId: org._id.toString(),
      clientId: app.clientId,
      scopes: decoded.scope ? decoded.scope.split(' ').filter(Boolean) : [],
    };
    req.applicationTokenPayload = decoded;

    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Helper middleware requiring specific application token scope.
 */
export function requireApplicationScope(requiredScope: string) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.applicationPrincipal) {
      return next(new AuthenticationError('Application authorization required'));
    }

    if (!req.applicationPrincipal.scopes.includes(requiredScope)) {
      return next(
        new ForbiddenError(
          `Insufficient application token scope. Required: ${requiredScope}`,
        ),
      );
    }

    next();
  };
}
