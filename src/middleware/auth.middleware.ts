/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { Session, SessionDocument } from '../modules/sessions/models';
import { User, UserDocument } from '../modules/identity/models';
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

    const session = await Session.findOne({
      sessionId,
      status: 'ACTIVE',
      expiresAt: { $gt: new Date() },
    });

    if (!session) {
      throw new AuthenticationError('Invalid or expired session');
    }

    const user = await User.findById(session.userId);
    if (!user || user.status !== 'ACTIVE') {
      throw new AuthenticationError('User account not found or inactive');
    }

    // Touch lastActiveAt
    session.lastActiveAt = new Date();
    await session.save();

    req.userId = user._id.toString();
    req.user = user;
    req.session = session;

    next();
  } catch (error) {
    next(error);
  }
}
