import { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import { getConfig } from '../config';

/**
 * ALE-BE-067: Centralized Security Headers Middleware.
 * Applies HSTS, MIME sniffing protection, Referrer Policy, CSP, and Frame protections.
 */
export function createSecurityHeadersMiddleware() {
  const config = getConfig();

  const helmetMiddleware = helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        connectSrc: ["'self'", 'http:', 'https:'],
        fontSrc: ["'self'", 'https:', 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    crossOriginOpenerPolicy: false,
    hsts: config.isProduction
      ? {
          maxAge: 31536000,
          includeSubDomains: true,
          preload: true,
        }
      : false,
    noSniff: true,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    xFrameOptions: { action: 'sameorigin' },
  });

  return (req: Request, res: Response, next: NextFunction): void => {
    // Disable server fingerprinting
    res.removeHeader('X-Powered-By');
    helmetMiddleware(req, res, next);
  };
}

export const securityHeadersMiddleware = createSecurityHeadersMiddleware();

