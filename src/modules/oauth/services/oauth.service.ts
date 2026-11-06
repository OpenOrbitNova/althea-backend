import { Types } from 'mongoose';
import { Application, ApplicationRedirectUri } from '../../applications/models';
import { providerAvailabilityService } from '../../applications/services/provider-availability.service';
import { authService } from '../../identity/services/auth.service';
import { User, UserDocument } from '../../identity/models/user.model';
import { oauthTransactionService } from './oauth-transaction.service';
import {
  OAuthTransactionDocument,
  CodeChallengeMethod,
} from '../models';
import {
  NotFoundError,
  ValidationError,
  ForbiddenError,
} from '../../../shared/errors';
import { RequestContext } from '../../providers/types';
import { getLogger } from '../../../config';

export const ALLOWED_OAUTH_SCOPES = ['openid', 'profile', 'email', 'offline_access'];

export interface AuthorizeRequestParams {
  client_id?: string;
  redirect_uri?: string;
  response_type?: string;
  scope?: string;
  state?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  nonce?: string;
}

export interface AuthorizeResult {
  transaction: OAuthTransactionDocument;
  authenticated: boolean;
  user?: UserDocument;
}

export interface HostedTransactionDetailsDto {
  transactionId: string;
  application: {
    id: string;
    name: string;
    slug: string;
    clientId: string;
  };
  scopes: string[];
  authMethods: unknown;
  redirectUri: string;
  status: string;
  expiresAt: Date;
}

export class OAuthService {
  /**
   * ALE-BE-036: OAuth 2.0 / OIDC Authorization Request Processor
   */
  async authorize(
    params: AuthorizeRequestParams,
    userSession?: { userId: Types.ObjectId; sessionId: string },
  ): Promise<AuthorizeResult> {
    const logger = getLogger();

    // 1. Validate client_id
    if (!params.client_id || typeof params.client_id !== 'string') {
      throw new ValidationError('client_id is required', 'invalid_request');
    }

    const app = await Application.findOne({ clientId: params.client_id.trim() });
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application with specified client_id not found', 'invalid_client');
    }

    if (app.status !== 'ACTIVE') {
      throw new ForbiddenError(`Application is ${app.status.toLowerCase()}`, 'unauthorized_client');
    }

    // 2. Validate redirect_uri
    if (!params.redirect_uri || typeof params.redirect_uri !== 'string') {
      throw new ValidationError('redirect_uri is required', 'invalid_request');
    }

    const redirectUri = params.redirect_uri.trim();

    // Reject URI fragments (#) per OAuth 2.0 RFC 6749 Section 3.1.2
    if (redirectUri.includes('#')) {
      throw new ValidationError('redirect_uri must not contain a fragment', 'invalid_request_uri');
    }

    // Validate URI structure
    try {
      new URL(redirectUri);
    } catch {
      throw new ValidationError('redirect_uri must be a valid absolute URI', 'invalid_request_uri');
    }

    // CRITICAL SECURITY INVARIANT: Exact registered redirect URI matching
    const registeredUri = await ApplicationRedirectUri.findOne({
      applicationId: app._id,
      uri: redirectUri,
    });

    if (!registeredUri) {
      logger.warn(
        { applicationId: app._id, redirectUri },
        '[OAuthService] Rejected unregistered redirect URI',
      );
      throw new ValidationError(
        'The specified redirect_uri is not registered for this application',
        'invalid_request_uri',
      );
    }

    // 3. Validate response_type
    if (params.response_type !== 'code') {
      throw new ValidationError(
        "Unsupported response_type. Only 'code' is supported.",
        'unsupported_response_type',
      );
    }

    // 4. Validate and parse scopes
    let scopes = ['openid'];
    if (params.scope && typeof params.scope === 'string') {
      scopes = params.scope
        .trim()
        .split(/[\s,]+/)
        .filter(Boolean);
    }

    const invalidScopes = scopes.filter((s) => !ALLOWED_OAUTH_SCOPES.includes(s));
    if (invalidScopes.length > 0) {
      throw new ValidationError(
        `Requested scope contains unsupported scope(s): ${invalidScopes.join(', ')}`,
        'invalid_scope',
      );
    }

    // 5. Validate PKCE
    let codeChallengeMethod: CodeChallengeMethod | undefined;
    if (params.code_challenge) {
      if (params.code_challenge_method) {
        if (params.code_challenge_method === 'S256' || params.code_challenge_method === 'plain') {
          codeChallengeMethod = params.code_challenge_method as CodeChallengeMethod;
        } else {
          throw new ValidationError(
            `Unsupported code_challenge_method '${params.code_challenge_method}'. Only 'S256' is supported.`,
            'invalid_request',
          );
        }
      } else {
        codeChallengeMethod = 'plain'; // OAuth 2.0 PKCE default
      }

      if (params.code_challenge.length < 43 || params.code_challenge.length > 128) {
        throw new ValidationError(
          'code_challenge must be between 43 and 128 characters',
          'invalid_request',
        );
      }
    }

    // 6. Create authorization transaction
    const transaction = await oauthTransactionService.createTransaction({
      applicationId: app._id,
      clientId: app.clientId,
      redirectUri,
      responseType: params.response_type,
      scopes,
      state: params.state ? params.state.trim() : undefined,
      codeChallenge: params.code_challenge ? params.code_challenge.trim() : undefined,
      codeChallengeMethod,
      nonce: params.nonce ? params.nonce.trim() : undefined,
    });

    // 7. Check if user already possesses a valid, active Alethia session
    if (userSession && userSession.userId) {
      const existingUser = await User.findById(userSession.userId);
      if (existingUser && existingUser.status === 'ACTIVE') {
        await oauthTransactionService.markAuthenticated(
          transaction.transactionId,
          existingUser._id,
        );

        return {
          transaction,
          authenticated: true,
          user: existingUser,
        };
      }
    }

    return {
      transaction,
      authenticated: false,
    };
  }

  /**
   * Retrieves safe, trusted transaction metadata for hosted frontend presentation.
   */
  async getHostedTransactionDetails(
    transactionId: string,
  ): Promise<HostedTransactionDetailsDto> {
    const transaction = await oauthTransactionService.getTransaction(transactionId);
    const app = await Application.findById(transaction.applicationId);

    if (!app || app.status !== 'ACTIVE') {
      throw new NotFoundError('Associated application not found or inactive');
    }

    const authMethods = await providerAvailabilityService.computeState(
      app.authMethods,
      app._id,
    );

    return {
      transactionId: transaction.transactionId,
      application: {
        id: app._id.toString(),
        name: app.name,
        slug: app.slug,
        clientId: app.clientId,
      },
      scopes: transaction.scopes,
      authMethods,
      redirectUri: transaction.redirectUri,
      status: transaction.authorizationStatus,
      expiresAt: transaction.expiresAt,
    };
  }

  /**
   * ALE-FE-016: Authenticates user credentials within the context of a hosted authorization transaction.
   */
  async authenticateHostedTransaction(
    transactionId: string,
    credentials: { email: string; password: string },
    ctx: RequestContext = {},
  ) {
    const transaction = await oauthTransactionService.getTransaction(transactionId);

    // Re-verify that application has password authentication enabled
    const app = await Application.findById(transaction.applicationId);
    if (!app || !app.authMethods.includes('PASSWORD')) {
      throw new ForbiddenError('Password authentication is disabled for this application');
    }

    // Authenticate user through standard identity service
    const loginResult = await authService.login(credentials, ctx);

    // Transition transaction state to AUTHENTICATED & AUTHORIZED
    await oauthTransactionService.markAuthenticated(
      transaction.transactionId,
      new Types.ObjectId(loginResult.user.id),
    );

    return {
      session: loginResult.session,
      user: loginResult.user,
      transaction,
      redirectUri: transaction.redirectUri,
    };
  }

  /**
   * Cancels a hosted authorization transaction.
   */
  async cancelHostedTransaction(transactionId: string) {
    const transaction = await oauthTransactionService.cancelTransaction(transactionId);
    return {
      transactionId: transaction.transactionId,
      status: transaction.authorizationStatus,
    };
  }
}

export const oauthService = new OAuthService();

