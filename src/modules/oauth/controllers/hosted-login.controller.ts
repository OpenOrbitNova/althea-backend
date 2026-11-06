import { Request, Response, NextFunction } from 'express';
import { hostedLoginService } from '../services/hosted-login.service';
import { extractSessionId } from '../../../middleware/auth.middleware';
import { sessionService } from '../../sessions/services';
import { authService } from '../../identity/services/auth.service';
import { auditService } from '../../audit/services/audit.service';
import {
  AuthenticationError,
  BadRequestError,
} from '../../../shared/errors';
import { RequestContext } from '../../providers/types';

export class HostedLoginController {
  /**
   * ALE-BE-087: POST /api/v1/hosted-login/sessions
   * Creates a hosted login session using application access token.
   */
  async createSession(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.applicationPrincipal) {
        throw new AuthenticationError('Application authorization token required');
      }

      const ctx: RequestContext = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      const result = await hostedLoginService.createSession(
        req.applicationPrincipal,
        req.body,
        ctx,
      );

      res.status(201).json({
        status: 'success',
        data: result,
      });
    } catch (err) {
      next(err);
    }
  }

  /**
   * ALE-BE-089: GET /api/v1/hosted-login/config
   * Returns safe application configuration for the hosted login frontend.
   */
  async getConfig(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const token =
        (req.query.token as string) ||
        (req.headers['x-hosted-token'] as string) ||
        (req.body && req.body.token);

      if (!token) {
        throw new BadRequestError('Hosted login token is required');
      }

      const config = await hostedLoginService.getBootstrapConfig(token);

      res.status(200).json({
        status: 'success',
        data: config,
      });
    } catch (err) {
      next(err);
    }
  }

  /**
   * ALE-BE-096: POST /api/v1/hosted-login/authorize
   * Completes hosted login via SSO session or credential login.
   * Evaluates application policy, provisions user, and issues authorization code.
   */
  async authorize(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { token, email, password, invitationToken } = req.body || {};

      if (!token) {
        throw new BadRequestError('Hosted login token is required');
      }

      const ctx: RequestContext = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      let authenticatedUserId: string | null = null;
      let isSSO = false;

      // 1. Check for active Alethia session (SSO)
      const sessionId = extractSessionId(req);
      if (sessionId) {
        const validated = await sessionService.validateSession(sessionId);
        if (validated && validated.user && validated.user.status === 'ACTIVE') {
          authenticatedUserId = validated.user._id.toString();
          isSSO = true;
        }
      }

      // 2. If not authenticated via SSO, authenticate with supplied credentials
      if (!authenticatedUserId) {
        if (!email || !password) {
          throw new AuthenticationError(
            'Authentication required. Please provide email and password, or an active session.',
          );
        }

        const loginResult = await authService.login(
          { email: email.trim(), password },
          ctx,
        );

        authenticatedUserId = loginResult.user.id;

        // Set Alethia session cookie for future SSO
        res.cookie('alethia_session', loginResult.session.sessionId, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          sameSite: 'lax',
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });
      }

      // If SSO was used, record audit event
      if (isSSO) {
        await auditService.record({
          eventType: 'SSO_SESSION_REUSED',
          category: 'AUTHENTICATION',
          severity: 'LOW',
          status: 'SUCCESS',
          userId: authenticatedUserId,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
        });
      }

      // 3. Complete hosted login through HostedLoginService
      const result = await hostedLoginService.completeHostedLogin(
        token,
        authenticatedUserId,
        {
          invitationToken,
          ctx,
        },
      );

      res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (err) {
      next(err);
    }
  }
}

export const hostedLoginController = new HostedLoginController();
