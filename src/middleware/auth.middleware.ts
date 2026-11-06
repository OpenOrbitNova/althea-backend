/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { SessionDocument } from '../modules/sessions/models';
import { UserDocument } from '../modules/identity/models';
import { sessionService } from '../modules/sessions/services';
import { AuthenticationError } from '../shared/errors';

declare global {
  namespace Express {
    interface Request {
      user?: UserDocument;
      session?: SessionDocument;
    }
  }
}
/* eslint-enable @typescript-eslint/no-namespace */

export function extractSessionId(req: Request): string | null {
  // 1. Check header x-session-id
  const headerSessionId = req.headers['x-session-id'];
  if (typeof headerSessionId === 'string' && headerSessionId.trim()) {
    return headerSessionId.trim();
  }

  // 2. Check Authorization Bearer header
  const authHeader = req.headers['authorization'];
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    return authHeader.substring(7).trim();
  }

  // 3. Check Cookie header
  const cookieHeader = req.headers['cookie'];
  if (typeof cookieHeader === 'string') {
    const cookies = cookieHeader.split(';');
    for (const cookie of cookies) {
      const [key, value] = cookie.trim().split('=');
      if (key === 'alethia_session' && value) {
        return decodeURIComponent(value);
      }
    }
  }

  return null;
}

export async function requireAuth(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const sessionId = extractSessionId(req);
    if (!sessionId) {
      throw new AuthenticationError('Authentication required');
    }

    const validated = await sessionService.validateSession(sessionId);
    if (!validated) {
      throw new AuthenticationError('Invalid or expired session');
    }

    req.userId = validated.user._id.toString();
    req.user = validated.user;
    req.session = validated.session;

    next();
  } catch (error) {
    next(error);
  }
}
