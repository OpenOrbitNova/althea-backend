import crypto from 'crypto';
import { Types } from 'mongoose';
import { Application, ApplicationRedirectUri, ApplicationAccess } from '../../applications/models';
import { Organization, OrganizationMember } from '../../organizations/models';
import { providerAvailabilityService } from '../../applications/services/provider-availability.service';
import { authService } from '../../identity/services/auth.service';
import { User, UserDocument } from '../../identity/models/user.model';
import { sessionService } from '../../sessions/services';
import { AuditLog } from '../../audit/models';
import { oauthTransactionService } from './oauth-transaction.service';
import { authorizationCodeService } from './authorization-code.service';
import {
  OAuthTransactionDocument,
  CodeChallengeMethod,
} from '../models';
import {
  BadRequestError,
  NotFoundError,
  ValidationError,
  ForbiddenError,
  ConflictError,
  AuthenticationError,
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
  prompt?: string;
}

export interface AuthorizeResult {
  transaction: OAuthTransactionDocument;
  authenticated: boolean;
  user?: UserDocument;
  code?: string;
  redirectUri?: string;
}

export interface HostedTransactionDetailsDto {
  transactionId: string;
  application: {
    id: string;
    name: string;
    slug: string;
    clientId: string;
  };
  organization?: {
    id: string;
    name: string;
  };
  scopes: string[];
  authMethods: unknown;
  redirectUri: string;
  status: string;
  expiresAt: Date;
  sso?: {
    available: boolean;
    user?: {
      id: string;
      email: string;
      displayName?: string;
    };
    error?: string;
  };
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

    // WILD-002, WILD-005: Validate tenant organization boundary
    const org = await Organization.findById(app.organizationId);
    if (org && org.status !== 'ACTIVE') {
      throw new ForbiddenError(
        `Application belongs to an organization that is ${org.status.toLowerCase()}`,
        'unauthorized_client',
      );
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
      organizationId: app.organizationId,
      clientId: app.clientId,
      redirectUri,
      responseType: params.response_type,
      scopes,
      state: params.state ? params.state.trim() : undefined,
      codeChallenge: params.code_challenge ? params.code_challenge.trim() : undefined,
      codeChallengeMethod,
      nonce: params.nonce ? params.nonce.trim() : undefined,
    });

    // 7. Check if user already possesses a valid, active Alethia session (ALE-BE-056 SSO Detection)
    const isPromptLogin = params.prompt === 'login';
    const isPromptNone = params.prompt === 'none';

    if (!isPromptLogin && userSession && userSession.userId) {
      const existingUser = await User.findById(userSession.userId);
      if (existingUser && existingUser.status === 'ACTIVE') {
        // Tenant boundary & Application Access Check (WILD-003, WILD-005, WILD-008)
        let isAuthorized = true;
        if (org) {
          const isOwner = org.ownerId && org.ownerId.equals(existingUser._id);
          const member = await OrganizationMember.findOne({
            organizationId: org._id,
            userId: existingUser._id,
            status: 'ACTIVE',
          });

          if (!isOwner && !member) {
            throw new ForbiddenError(
              'User is not an active member of the organization that owns this application',
              'access_denied',
            );
          }

          // Check application access
          const access = await ApplicationAccess.findOne({
            applicationId: app._id,
            userId: existingUser._id,
          });

          if (access && access.status !== 'ACTIVE') {
            throw new ForbiddenError(
              'User application access has been revoked or suspended',
              'access_denied',
            );
          }

          isAuthorized = isOwner || Boolean(member);
        }

        if (isAuthorized) {
          await oauthTransactionService.markAuthenticated(
            transaction.transactionId,
            existingUser._id,
          );

          // Emit SSO session detection audit event
          await AuditLog.create({
            eventId: crypto.randomUUID(),
            eventType: 'SSO_SESSION_DETECTED',
            userId: existingUser._id,
            applicationId: app._id,
            organizationId: app.organizationId,
            status: 'SUCCESS',
            metadata: {
              transactionId: transaction.transactionId,
              sessionId: userSession.sessionId,
            },
          });

          // Generate authorization code for this SSO session
          const { rawCode } = await authorizationCodeService.generateCode({
            clientId: transaction.clientId,
            applicationId: transaction.applicationId,
            organizationId: app.organizationId,
            userId: existingUser._id,
            sessionId: userSession.sessionId,
            redirectUri: transaction.redirectUri,
            scopes: transaction.scopes,
            transactionId: transaction.transactionId,
            codeChallenge: transaction.codeChallenge,
            codeChallengeMethod: transaction.codeChallengeMethod,
          });

          const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
            code: rawCode,
            state: transaction.state,
          });

          await oauthTransactionService.markCompleted(transaction.transactionId);

          return {
            transaction,
            authenticated: true,
            user: existingUser,
            code: rawCode,
            redirectUri: callbackUrl,
          };
        }
      }
    }

    if (isPromptNone) {
      throw new ForbiddenError('Login required', 'login_required');
    }

    return {
      transaction,
      authenticated: false,
    };
  }

  /**
   * Safely constructs an OAuth callback URL with query parameters.
   * RFC 6749 Section 3.1.2: The endpoint URI MUST NOT include a fragment component.
   */
  buildCallbackUrl(baseUri: string, params: Record<string, string | undefined>): string {
    if (!baseUri || typeof baseUri !== 'string') {
      throw new ValidationError('Redirect URI is required');
    }

    if (baseUri.includes('#')) {
      throw new ValidationError('Redirect URI must not contain a fragment identifier');
    }

    const url = new URL(baseUri);
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null) {
        url.searchParams.set(key, value);
      }
    });

    // Ensure no fragment is present
    url.hash = '';

    return url.toString();
  }

  /**
   * Builds an OAuth error redirect URL according to RFC 6749 Section 4.1.2.1.
   */
  buildErrorCallbackUrl(
    baseUri: string,
    error: string,
    errorDescription?: string,
    state?: string,
  ): string {
    return this.buildCallbackUrl(baseUri, {
      error,
      error_description: errorDescription,
      state,
    });
  }

  /**
   * Retrieves safe, trusted transaction metadata for hosted frontend presentation.
   * ALE-BE-056: Detects active browser session and populates trusted application and SSO metadata.
   */
  async getHostedTransactionDetails(
    transactionId: string,
    sessionId?: string,
  ): Promise<HostedTransactionDetailsDto> {
    const transaction = await oauthTransactionService.getTransaction(transactionId);
    const app = await Application.findById(transaction.applicationId);

    if (!app || app.status !== 'ACTIVE') {
      throw new NotFoundError('Associated application not found or inactive');
    }

    const org = await Organization.findById(app.organizationId);

    const authMethods = await providerAvailabilityService.computeState(
      app.authMethods,
      app._id,
    );

    let sso: HostedTransactionDetailsDto['sso'];

    if (sessionId) {
      const validated = await sessionService.validateSession(sessionId);
      if (validated) {
        const { user } = validated;

        // Tenant boundary & Application Access Check (WILD-003, WILD-005, WILD-008)
        let isAuthorized = true;
        if (org) {
          const isOwner = org.ownerId && org.ownerId.equals(user._id);
          const member = await OrganizationMember.findOne({
            organizationId: org._id,
            userId: user._id,
            status: 'ACTIVE',
          });

          const access = await ApplicationAccess.findOne({
            applicationId: app._id,
            userId: user._id,
          });

          if (!isOwner && !member) {
            isAuthorized = false;
          } else if (access && access.status !== 'ACTIVE') {
            isAuthorized = false;
          }
        }

        if (isAuthorized) {
          sso = {
            available: true,
            user: {
              id: user._id.toString(),
              email: user.email,
              displayName: user.displayName || user.username || user.email.split('@')[0],
            },
          };
        } else {
          sso = {
            available: false,
            error: 'Your signed-in account is not authorized for this organization.',
          };
        }
      }
    }

    return {
      transactionId: transaction.transactionId,
      application: {
        id: app._id.toString(),
        name: app.name,
        slug: app.slug,
        clientId: app.clientId,
      },
      organization: org
        ? {
            id: org._id.toString(),
            name: org.name,
          }
        : undefined,
      scopes: transaction.scopes,
      authMethods,
      redirectUri: transaction.redirectUri,
      status: transaction.authorizationStatus,
      expiresAt: transaction.expiresAt,
      sso,
    };
  }

  /**
   * ALE-FE-021 & ALE-BE-056: Completes hosted authorization for an authenticated SSO session.
   * Generates authorization code and returns callback URL.
   */
  async continueHostedTransaction(
    transactionId: string,
    sessionId: string,
    ctx: RequestContext = {},
  ) {
    if (!sessionId) {
      throw new AuthenticationError('Valid Alethia session is required to continue SSO');
    }

    const validated = await sessionService.validateSession(sessionId);
    if (!validated) {
      throw new AuthenticationError('Invalid or expired session');
    }

    const { session, user } = validated;
    const transaction = await oauthTransactionService.getTransaction(transactionId);

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Authorization transaction has already been completed');
    }

    if (transaction.authorizationStatus === 'CANCELLED') {
      throw new ForbiddenError('Cannot continue cancelled authorization transaction');
    }

    if (transaction.expiresAt && new Date(transaction.expiresAt).getTime() < Date.now()) {
      throw new ValidationError('Authorization transaction has expired');
    }

    const app = await Application.findById(transaction.applicationId);
    if (!app || app.status !== 'ACTIVE') {
      throw new NotFoundError('Associated application not found or inactive');
    }

    const org = await Organization.findById(app.organizationId);
    if (org && org.status !== 'ACTIVE') {
      throw new ForbiddenError(
        `Application belongs to an organization that is ${org.status.toLowerCase()}`,
        'unauthorized_client',
      );
    }

    // Tenant boundary & Application Access Check (WILD-003, WILD-005, WILD-008)
    if (org) {
      const isOwner = org.ownerId && org.ownerId.equals(user._id);
      const member = await OrganizationMember.findOne({
        organizationId: org._id,
        userId: user._id,
        status: 'ACTIVE',
      });

      if (!isOwner && !member) {
        throw new ForbiddenError(
          'User is not an active member of the organization that owns this application',
          'access_denied',
        );
      }

      const access = await ApplicationAccess.findOne({
        applicationId: app._id,
        userId: user._id,
      });

      if (access && access.status !== 'ACTIVE') {
        throw new ForbiddenError(
          'User application access has been revoked or suspended',
          'access_denied',
        );
      }
    }

    // Verify application redirect URI is still active
    const isRegistered = await ApplicationRedirectUri.findOne({
      applicationId: transaction.applicationId,
      uri: transaction.redirectUri,
    });

    if (!isRegistered) {
      throw new BadRequestError('The transaction redirect_uri is not registered for this application');
    }

    // Mark transaction authenticated
    await oauthTransactionService.markAuthenticated(transaction.transactionId, user._id);

    // Generate authorization code
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: transaction.clientId,
      applicationId: transaction.applicationId,
      organizationId: app.organizationId,
      userId: user._id,
      sessionId: session.sessionId,
      redirectUri: transaction.redirectUri,
      scopes: transaction.scopes,
      transactionId: transaction.transactionId,
      codeChallenge: transaction.codeChallenge,
      codeChallengeMethod: transaction.codeChallengeMethod,
      ctx,
    });

    // Mark transaction COMPLETED
    await oauthTransactionService.markCompleted(transaction.transactionId);

    // Audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'SSO_SESSION_AUTHORIZED',
      userId: user._id,
      applicationId: app._id,
      organizationId: app.organizationId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        transactionId: transaction.transactionId,
        sessionId: session.sessionId,
      },
    });

    const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
      code: rawCode,
      state: transaction.state,
    });

    return {
      code: rawCode,
      state: transaction.state,
      redirectUri: callbackUrl,
      user: {
        id: user._id.toString(),
        email: user.email,
        displayName: user.displayName || user.username || user.email.split('@')[0],
      },
    };
  }

  /**
   * ALE-FE-016 & ALE-BE-038: Authenticates user credentials within the context of a hosted authorization transaction
   * and issues an authorization code with the client redirect URL.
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

    // Generate cryptographically secure authorization code (ALE-BE-037)
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: transaction.clientId,
      applicationId: transaction.applicationId,
      organizationId: app.organizationId,
      userId: new Types.ObjectId(loginResult.user.id),
      sessionId: loginResult.session.sessionId,
      redirectUri: transaction.redirectUri,
      scopes: transaction.scopes,
      transactionId: transaction.transactionId,
      codeChallenge: transaction.codeChallenge,
      codeChallengeMethod: transaction.codeChallengeMethod,
      ctx,
    });

    // Mark transaction COMPLETED (replay attack prevention)
    await oauthTransactionService.markCompleted(transaction.transactionId);

    // Construct secure callback URL (ALE-BE-038)
    const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
      code: rawCode,
      state: transaction.state,
    });

    return {
      session: loginResult.session,
      user: loginResult.user,
      transaction,
      code: rawCode,
      state: transaction.state,
      redirectUri: callbackUrl,
    };
  }

  /**
   * ALE-BE-038: Completes an authorized transaction and issues an authorization code with callback redirect URL.
   */
  async completeAuthorization(transactionId: string, ctx: RequestContext = {}) {
    const transaction = await oauthTransactionService.getTransaction(transactionId);

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Authorization transaction has already been completed');
    }

    if (transaction.authorizationStatus === 'CANCELLED') {
      throw new ForbiddenError('Cannot complete cancelled authorization transaction');
    }

    if (transaction.authorizationStatus !== 'AUTHORIZED') {
      throw new ValidationError('Authorization transaction is not in an authorized state');
    }

    if (!transaction.userId) {
      throw new ValidationError('No authenticated user is associated with this transaction');
    }

    // Verify application redirect URI is still active
    const isRegistered = await ApplicationRedirectUri.findOne({
      applicationId: transaction.applicationId,
      uri: transaction.redirectUri,
    });

    if (!isRegistered) {
      throw new BadRequestError('The transaction redirect_uri is not registered for this application');
    }

    // Generate authorization code
    const app = await Application.findById(transaction.applicationId);
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: transaction.clientId,
      applicationId: transaction.applicationId,
      organizationId: transaction.organizationId || app?.organizationId,
      userId: transaction.userId,
      sessionId: `ses_${transaction.userId.toString()}`,
      redirectUri: transaction.redirectUri,
      scopes: transaction.scopes,
      transactionId: transaction.transactionId,
      codeChallenge: transaction.codeChallenge,
      codeChallengeMethod: transaction.codeChallengeMethod,
      ctx,
    });

    // Mark transaction COMPLETED
    await oauthTransactionService.markCompleted(transaction.transactionId);

    // Build secure callback URL
    const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
      code: rawCode,
      state: transaction.state,
    });

    return {
      code: rawCode,
      state: transaction.state,
      redirectUri: callbackUrl,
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

