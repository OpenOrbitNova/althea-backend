import { Request, Response, NextFunction } from 'express';
import { v4 as uuidv4 } from 'uuid';

/* eslint-disable @typescript-eslint/no-namespace */
declare global {
  namespace Express {
    interface Request {
      urc?: string;
      uniqueReferenceCode?: string;
      clientTimestamp?: number;
    }
  }
}
/* eslint-enable @typescript-eslint/no-namespace */

const UUID_V4_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const THIRTEEN_DIGIT_REGEX = /^\d{13}$/;

export interface CorrelationHeaders {
  urc: string;
  uniqueReferenceCode: string;
  clientTimestamp: number;
}

export function validateCorrelationHeaders(req: Request, res: Response, next: NextFunction): void {
  // Allow browser CORS preflight OPTIONS requests without correlation headers
  if (req.method === 'OPTIONS') {
    return next();
  }

  const urcHeader = req.headers['urc'];
  const uniqueReferenceCodeHeader = req.headers['unique-reference-code'];
  const clientTimestampHeader =
    req.headers['clienttimestamp'] ?? req.headers['clienttimestamp'.toLowerCase()];

  // External OAuth endpoints (e.g., callbacks, token endpoint, provider authorize) are accessed by standard OAuth clients
  // and browsers directly, and cannot contain internal correlation headers. Auto-generate or populate correlation metadata.
  const normalizedPath = (req.originalUrl || req.path || '').split('?')[0];
  const isExternalOAuthEndpoint =
    normalizedPath === '/health' ||
    normalizedPath.startsWith('/oauth') ||
    normalizedPath.startsWith('/api/v1/oauth') ||
    normalizedPath.startsWith('/oidc') ||
    normalizedPath.startsWith('/api/v1/oidc') ||
    normalizedPath.startsWith('/api/v1/auth/github') ||
    normalizedPath.startsWith('/api/v1/auth/google') ||
    (normalizedPath.includes('/auth/') && normalizedPath.endsWith('/callback')) ||
    (normalizedPath.includes('/auth/') && normalizedPath.includes('/authorize')) ||
    normalizedPath === '/api/v1/auth/github' ||
    normalizedPath === '/api/v1/auth/google' ||
    normalizedPath.endsWith('/userinfo') ||
    normalizedPath.includes('/.well-known/') ||
    normalizedPath.endsWith('/jwks.json') ||
    normalizedPath.endsWith('/openid-configuration');

  if (isExternalOAuthEndpoint) {
    const urc =
      typeof urcHeader === 'string' && UUID_V4_REGEX.test(urcHeader.trim())
        ? urcHeader.trim()
        : uuidv4();
    const clientTimestamp =
      typeof clientTimestampHeader === 'string' &&
      THIRTEEN_DIGIT_REGEX.test(clientTimestampHeader.trim())
        ? Number(clientTimestampHeader.trim())
        : Date.now();

    req.urc = urc;
    req.uniqueReferenceCode = urc;
    req.clientTimestamp = clientTimestamp;

    res.setHeader('urc', urc);
    res.setHeader('unique-reference-code', urc);

    return next();
  }

  const errors: string[] = [];

  // Validate urc
  const urc =
    typeof urcHeader === 'string'
      ? urcHeader.trim()
      : Array.isArray(urcHeader)
        ? urcHeader[0].trim()
        : '';
  if (!urc) {
    errors.push("Missing compulsory header 'urc'");
  } else if (!UUID_V4_REGEX.test(urc)) {
    errors.push("Header 'urc' must be a valid UUID-v4");
  }

  // Validate unique-reference-code
  const uniqueRefCode =
    typeof uniqueReferenceCodeHeader === 'string'
      ? uniqueReferenceCodeHeader.trim()
      : Array.isArray(uniqueReferenceCodeHeader)
        ? uniqueReferenceCodeHeader[0].trim()
        : '';

  if (!uniqueRefCode) {
    errors.push("Missing compulsory header 'unique-reference-code'");
  } else if (!UUID_V4_REGEX.test(uniqueRefCode)) {
    errors.push("Header 'unique-reference-code' must be a valid UUID-v4");
  } else if (urc && uniqueRefCode !== urc) {
    errors.push("Header 'unique-reference-code' must match header 'urc'");
  }

  // Validate clientTimestamp
  const clientTsStr =
    typeof clientTimestampHeader === 'string'
      ? clientTimestampHeader.trim()
      : Array.isArray(clientTimestampHeader)
        ? clientTimestampHeader[0].trim()
        : '';

  if (!clientTsStr) {
    errors.push("Missing compulsory header 'clientTimestamp'");
  } else if (!THIRTEEN_DIGIT_REGEX.test(clientTsStr)) {
    errors.push("Header 'clientTimestamp' must be a 13-digit Unix millisecond timestamp");
  }

  if (errors.length > 0) {
    res.status(400).json({
      error: {
        code: 'INVALID_REQUEST',
        message: 'Compulsory headers validation failed',
        requestId: urc || 'unknown',
        details: errors,
      },
    });
    return;
  }

  // Attach valid headers to request context and outgoing response
  req.urc = urc;
  req.uniqueReferenceCode = uniqueRefCode;
  req.clientTimestamp = Number(clientTsStr);

  res.setHeader('urc', urc);
  res.setHeader('unique-reference-code', uniqueRefCode);

  next();
}
