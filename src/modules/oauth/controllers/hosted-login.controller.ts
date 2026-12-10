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
      const {
        token,
        email,
        password,
        invitationToken,
        isSignUp,
        mode,
        name,
        firstName,
        lastName,
      } = req.body || {};

      if (!token) {
        throw new BadRequestError('Hosted login token is required');
      }

      const ctx: RequestContext = {
        urc: (req.urc || req.headers['urc']) as string,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      };

      let authenticatedUserId: string | null = null;
      const isRegistration = Boolean(isSignUp || mode === 'signup');

      // SSO is removed - explicit credentials are required for application authentication
      if (!email || !password) {
        throw new AuthenticationError(
          isRegistration
            ? 'Email and password are required to create an account.'
            : 'Authentication required. Please provide email and password.',
        );
      }

      // Register new user if requested
      if (isRegistration) {
        let fName = firstName;
        let lName = lastName;
        if (!fName && name) {
          const parts = name.trim().split(/\s+/);
          fName = parts[0];
          lName = parts.slice(1).join(' ') || undefined;
        }

        await authService.register(
          {
            email: email.trim(),
            password,
            firstName: fName || 'User',
            lastName: lName,
            displayName: name?.trim() || fName || undefined,
          },
          ctx,
        );
      }

      const loginResult = await authService.login(
        { email: email.trim(), password },
        ctx,
      );

      authenticatedUserId = loginResult.user.id;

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
