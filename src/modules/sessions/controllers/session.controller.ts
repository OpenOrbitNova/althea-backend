import { Request, Response } from 'express';
import { sessionService } from '../services/session.service';
import { RequestContext } from '../../providers/types';

export class SessionController {
  /**
   * ALE-BE-052: List active sessions for the authenticated user.
   */
  async listSessions(req: Request, res: Response): Promise<void> {
    const userId = req.user!._id;
    const currentSessionId = req.session?.sessionId;

    const sessions = await sessionService.listUserSessions(userId, currentSessionId);

    res.status(200).json({
      status: 'success',
      data: {
        sessions,
      },
    });
  }

  /**
   * ALE-BE-053: Revoke individual session.
   */
  async revokeSession(req: Request, res: Response): Promise<void> {
    const userId = req.user!._id;
    const { sessionId } = req.params;
    const currentSessionId = req.session?.sessionId;

    const ctx: RequestContext = {
      urc: (req.headers['urc'] || req.headers['unique-reference-code']) as string,
      ipAddress: req.ip || req.socket.remoteAddress,
      userAgent: req.headers['user-agent'],
    };

    const result = await sessionService.revokeSession(userId, sessionId, ctx);
    const isCurrentSession = currentSessionId === sessionId;

    if (isCurrentSession) {
      res.clearCookie('alethia_session');
    }

    res.status(200).json({
      status: 'success',
      data: {
        message: 'Session revoked successfully',
        sessionId: result.sessionId,
        isCurrentSession,
      },
    });
  }

  /**
   * ALE-BE-054: Revoke all active sessions for the authenticated user.
   */
  async revokeAllSessions(req: Request, res: Response): Promise<void> {
    const userId = req.user!._id;
    const currentSessionId = req.session?.sessionId;
    const excludeCurrent = Boolean(req.body?.excludeCurrentSession);

    const ctx: RequestContext = {
      urc: (req.headers['urc'] || req.headers['unique-reference-code']) as string,
      ipAddress: req.ip || req.socket.remoteAddress,
      userAgent: req.headers['user-agent'],
    };

    const result = await sessionService.revokeAllSessions(userId, {
      excludeSessionId: excludeCurrent ? currentSessionId : undefined,
      ctx,
    });

    const currentSessionRevoked = !excludeCurrent;
    if (currentSessionRevoked) {
      res.clearCookie('alethia_session');
    }

    res.status(200).json({
      status: 'success',
      data: {
        message: 'All active sessions revoked successfully',
        revokedCount: result.revokedCount,
        currentSessionRevoked,
      },
    });
  }
}

export const sessionController = new SessionController();

