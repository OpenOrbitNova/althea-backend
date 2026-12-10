import { Request, Response, NextFunction } from 'express';
import { Types } from 'mongoose';
import { oauthService } from '../services/oauth.service';
import { sessionService } from '../../sessions/services';
import { extractSessionId } from '../../../middleware/auth.middleware';
import { AuthenticationError, ValidationError } from '../../../shared/errors';

export class OAuthController {
  /**
   * ALE-BE-036: OAuth 2.0 / OIDC Authorization Endpoint
   * GET /oauth/authorize & POST /oauth/authorize
   */
  async authorize(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const client_id = (req.query.client_id || req.body?.client_id) as string | undefined;
      const redirect_uri = (req.query.redirect_uri || req.body?.redirect_uri) as string | undefined;
      const response_type = (req.query.response_type || req.body?.response_type) as string | undefined;
      const scope = (req.query.scope || req.body?.scope) as string | undefined;
      const state = (req.query.state || req.body?.state) as string | undefined;
      const code_challenge = (req.query.code_challenge || req.body?.code_challenge) as string | undefined;
      const code_challenge_method = (req.query.code_challenge_method || req.body?.code_challenge_method) as string | undefined;
      const nonce = (req.query.nonce || req.body?.nonce) as string | undefined;
      const prompt = (req.query.prompt || req.body?.prompt) as string | undefined;

      // SSO is removed - OAuth authorization always requires explicit authentication on hosted UI
      const result = await oauthService.authorize({
        client_id,
        redirect_uri,
        response_type,
        scope,
        state,
        code_challenge,
        code_challenge_method,
        nonce,
        prompt,
      });

      const frontendBaseUrl = process.env.FRONTEND_URL || 'http://localhost:3000';
      const hostedAuthUrl = `${frontendBaseUrl}/oauth/authorize?transaction_id=${result.transaction.transactionId}`;

      // Case A: User is already authenticated with valid session
      if (result.authenticated && result.user) {
        const finalRedirectUri = result.redirectUri || result.transaction.redirectUri;

        const prefersHtml = req.headers.accept?.includes('text/html') || req.accepts(['json', 'html']) === 'html';
        if (req.method === 'GET' && prefersHtml) {
          return res.redirect(finalRedirectUri);
        }

        res.status(200).json({
          status: 'success',
          data: {
            transactionId: result.transaction.transactionId,
            authenticated: true,
            user: {
              id: result.user._id.toString(),
              email: result.user.email,
              displayName: result.user.displayName,
            },
            code: result.code,
            redirectUri: finalRedirectUri,
            state: result.transaction.state,
          },
        });
        return;
      }

      // Case B: User must authenticate via hosted authentication interface
      const prefersHtml = req.headers.accept?.includes('text/html') || req.accepts(['json', 'html']) === 'html';
      if (req.method === 'GET' && prefersHtml) {
        return res.redirect(hostedAuthUrl);
      }

      res.status(200).json({
        status: 'success',
        data: {
          transactionId: result.transaction.transactionId,
          hostedAuthUrl,
          authenticated: false,
          state: result.transaction.state,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/oauth/transactions/:transactionId
   * Retrieves safe metadata for hosted frontend presentation.
   */
  async getTransactionDetails(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const sessionId = extractSessionId(req);
      const details = await oauthService.getHostedTransactionDetails(transactionId, sessionId || undefined);

      res.status(200).json({
        status: 'success',
        data: details,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-FE-021 & ALE-BE-056: POST /api/v1/oauth/transactions/:transactionId/continue
   * Completes authorization using existing authenticated Alethia browser session.
   */
  async continueHostedTransaction(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const sessionId = extractSessionId(req);
      if (!sessionId) {
        throw new AuthenticationError('Active session is required to continue authorization');
      }

      const result = await oauthService.continueHostedTransaction(transactionId, sessionId, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Authorization continued via SSO',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/oauth/transactions/:transactionId/authenticate
   * ALE-FE-016: Password login for hosted authorization flow.
   */
  async authenticateHostedTransaction(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const { email, password, isSignUp, mode, name, firstName, lastName, invitationToken } = req.body;

      const result = await oauthService.authenticateHostedTransaction(
        transactionId,
        { email, password, isSignUp, mode, name, firstName, lastName, invitationToken },
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: result.consentRequired ? 'Authentication successful, consent required' : 'Authentication successful',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/oauth/transactions/:transactionId/consent
   * User grants consent for requested scopes.
   */
  async grantConsent(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const result = await oauthService.grantConsent(transactionId, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Consent granted and authorization completed successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * ALE-BE-038: POST /api/v1/oauth/transactions/:transactionId/complete
   * Completes an authorized transaction and issues an authorization code with callback redirect URL.
   */
  async completeAuthorization(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const result = await oauthService.completeAuthorization(transactionId, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(200).json({
        status: 'success',
        message: 'Authorization completed successfully',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/oauth/transactions/:transactionId/cancel
   * Cancels authorization transaction.
   */
  async cancelHostedTransaction(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { transactionId } = req.params;
      const result = await oauthService.cancelHostedTransaction(transactionId);

      res.status(200).json({
        status: 'success',
        message: 'Authorization transaction cancelled',
        data: result,
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/v1/oauth/client-info
   * Retrieves safe public application info and branding by client_id.
   */
  async getClientInfo(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const clientId = (req.query.client_id || req.query.clientId) as string | undefined;
      if (!clientId || typeof clientId !== 'string') {
        throw new ValidationError('client_id query parameter is required', 'invalid_request');
      }

      const clientInfo = await oauthService.getPublicClientInfo(clientId.trim());
      res.status(200).json({
        status: 'success',
        data: clientInfo,
      });
    } catch (error) {
      next(error);
    }
  }
}

export const oauthController = new OAuthController();
