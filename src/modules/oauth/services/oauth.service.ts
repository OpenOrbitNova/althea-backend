import crypto from 'crypto';
import { Types } from 'mongoose';
import {
  Application,
  ApplicationRedirectUri,
  ApplicationAccess,
  ApplicationUser,
  ApplicationInvitation,
} from '../../applications/models';
import { domainPolicyService } from '../../applications/services/domain-policy.service';
import { hashPassword, verifyPassword } from '../../../infrastructure/crypto';
import { Organization, OrganizationMember } from '../../organizations/models';
import { providerAvailabilityService } from '../../applications/services/provider-availability.service';
import { applicationAuthorizationService } from '../../applications/services/application-authorization.service';
import { authService } from '../../identity/services/auth.service';
import { User, UserDocument } from '../../identity/models/user.model';
import { sessionService } from '../../sessions/services';
import { AuditLog } from '../../audit/models';
import { oauthTransactionService } from './oauth-transaction.service';
import { authorizationCodeService } from './authorization-code.service';
import {
  OAuthTransactionDocument,
  CodeChallengeMethod,
  OAuthConsent,
  HostedLoginSession,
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
    branding?: import('../../applications/models/application.model').IApplicationBranding;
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
  authenticatedUser?: {
    id: string;
    email?: string;
    displayName?: string;
  };
  consentRequired?: boolean;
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

    // prompt=none requires an established application authentication session (SSO is removed)
    if (params.prompt === 'none') {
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
    _sessionId?: string,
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

    let authenticatedUser: HostedTransactionDetailsDto['authenticatedUser'];
    let consentRequired = false;

    if (transaction.userId) {
      const appUser = await ApplicationUser.findById(transaction.userId);
      const user = appUser || (await User.findById(transaction.userId));
      if (user) {
        authenticatedUser = {
          id: user._id.toString(),
          email: user.email,
          displayName:
            ('profile' in user && user.profile?.displayName) ||
            (user as any).displayName ||
            (user as any).username ||
            user.email.split('@')[0],
        };
        const consent = await OAuthConsent.findOne({
          userId: user._id,
          applicationId: app._id,
        });
        const hasConsentedAllScopes =
          consent && transaction.scopes.every((s) => consent.scopes.includes(s));
        consentRequired = !hasConsentedAllScopes;
      }
    }

    return {
      transactionId: transaction.transactionId,
      application: {
        id: app._id.toString(),
        name: app.name,
        slug: app.slug,
        clientId: app.clientId,
        branding: app.branding || {
          layout: 'CARD_CENTERED',
          theme: 'DARK',
        },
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
      authenticatedUser,
      consentRequired,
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

      // Check application-level access (provisioned via hosted login / JIT onboarding)
      const access = await ApplicationAccess.findOne({
        applicationId: app._id,
        userId: user._id,
      });

      if (!isOwner && !member) {
        throw new ForbiddenError(
          'User is not an active member of the organization that owns this application',
          'access_denied',
        );
      }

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
    transaction.authorizationStatus = 'AUTHORIZED';
    await transaction.save();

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
    credentials: {
      email: string;
      password: string;
      isSignUp?: boolean;
      mode?: 'login' | 'signup';
      name?: string;
      firstName?: string;
      lastName?: string;
      invitationToken?: string;
    },
    ctx: RequestContext = {},
  ) {
    const transaction = await oauthTransactionService.getTransaction(transactionId);

    // Re-verify that application has password authentication enabled
    const app = await Application.findById(transaction.applicationId);
    if (!app || !app.authMethods.includes('PASSWORD')) {
      throw new ForbiddenError('Password authentication is disabled for this application');
    }

    const isRegistration = Boolean(credentials.isSignUp || credentials.mode === 'signup');
    const normalizedEmail = credentials.email.trim().toLowerCase();

    let appUser = await ApplicationUser.findOne({
      applicationId: app._id,
      email: normalizedEmail,
    });

    if (!isRegistration) {
      // Sign-In Flow:
      if (!appUser) {
        throw new AuthenticationError('No account found for this application. Please create an account first.');
      }

      if (appUser.status !== 'ACTIVE') {
        throw new ForbiddenError('Your account for this application has been suspended or revoked', 'access_denied');
      }

      if (!appUser.passwordHash || !appUser.authMethods.includes('PASSWORD')) {
        throw new AuthenticationError('This account was created using a social provider. Please sign in with your social provider.');
      }

      const isValidPassword = await verifyPassword(appUser.passwordHash, credentials.password);
      if (!isValidPassword) {
        throw new AuthenticationError('Invalid email or password');
      }

      appUser.lastLoginAt = new Date();
      await appUser.save();
    } else {
      // Sign-Up Flow:
      if (appUser) {
        if (appUser.passwordHash) {
          throw new ConflictError('An account is already registered for this application with this email address. Please sign in.');
        }
        // User exists via social provider but now wants to set/add a password
        appUser.passwordHash = await hashPassword(credentials.password);
        if (!appUser.authMethods.includes('PASSWORD')) {
          appUser.authMethods.push('PASSWORD');
        }
        appUser.lastLoginAt = new Date();
        await appUser.save();
      } else {
        // Enforce application access policy for new registration
        if (app.accessPolicy) {
          if (app.accessPolicy.type === 'INVITE_ONLY') {
            if (!credentials.invitationToken) {
              throw new ForbiddenError('This application is invite-only. A valid invitation token is required.', 'access_denied');
            }
            const invite = await ApplicationInvitation.findOne({
              applicationId: app._id,
              token: credentials.invitationToken,
              status: 'PENDING',
            });
            if (!invite || invite.expiresAt.getTime() <= Date.now()) {
              throw new ForbiddenError('Invitation token is invalid or expired', 'access_denied');
            }
            invite.status = 'ACCEPTED';
            invite.acceptedAt = new Date();
            await invite.save();
          } else if (app.accessPolicy.type === 'DOMAIN_RESTRICTED') {
            const isAllowed = domainPolicyService.isEmailAllowed(
              normalizedEmail,
              app.accessPolicy.allowedDomains || [],
            );
            if (!isAllowed) {
              throw new ForbiddenError(
                'Registration restricted to permitted email domains for this application',
                'access_denied',
              );
            }
          }
        }

        let fName = credentials.firstName?.trim();
        let lName = credentials.lastName?.trim();
        if (!fName && credentials.name) {
          const parts = credentials.name.trim().split(/\s+/);
          fName = parts[0];
          lName = parts.slice(1).join(' ') || undefined;
        }

        const hashedPassword = await hashPassword(credentials.password);
        appUser = await ApplicationUser.create({
          applicationId: app._id,
          organizationId: app.organizationId,
          email: normalizedEmail,
          passwordHash: hashedPassword,
          authMethods: ['PASSWORD'],
          identities: [],
          profile: {
            firstName: fName || 'User',
            lastName: lName,
            displayName: credentials.name?.trim() || fName || normalizedEmail.split('@')[0],
          },
          status: 'ACTIVE',
          roles: ['user'],
          emailVerified: false,
          lastLoginAt: new Date(),
        });

        await AuditLog.create({
          eventId: crypto.randomUUID(),
          eventType: 'USER_REGISTERED',
          userId: appUser._id,
          organizationId: app.organizationId,
          applicationId: app._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          status: 'SUCCESS',
          metadata: {
            email: normalizedEmail,
            mode: 'HOSTED_SIGNUP',
          },
        });
      }
    }

    const userObjectId = appUser._id;

    // Transition transaction state to AUTHENTICATED
    await oauthTransactionService.markAuthenticated(
      transaction.transactionId,
      userObjectId,
    );

    // Check if consent has already been granted for this application and all requested scopes
    const existingConsent = await OAuthConsent.findOne({
      userId: userObjectId,
      applicationId: app._id,
    });

    const hasConsentedAllScopes =
      existingConsent && transaction.scopes.every((s) => existingConsent.scopes.includes(s));

    const userPayload = {
      id: appUser._id.toString(),
      email: appUser.email,
      displayName: appUser.profile?.displayName || appUser.email.split('@')[0],
    };

    const sessionPayload = {
      sessionId: `ses_app_${appUser._id.toString()}`,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
    };

    if (!hasConsentedAllScopes) {
      // First-time login / registration -> requires explicit user consent
      return {
        consentRequired: true,
        session: sessionPayload,
        user: userPayload,
        transaction,
        scopes: transaction.scopes,
      };
    }

    // Generate cryptographically secure authorization code (ALE-BE-037)
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: transaction.clientId,
      applicationId: transaction.applicationId,
      organizationId: app.organizationId,
      userId: userObjectId,
      sessionId: sessionPayload.sessionId,
      redirectUri: transaction.redirectUri,
      scopes: transaction.scopes,
      transactionId: transaction.transactionId,
      codeChallenge: transaction.codeChallenge,
      codeChallengeMethod: transaction.codeChallengeMethod,
      ctx,
    });

    // Mark transaction COMPLETED (replay attack prevention)
    transaction.authorizationStatus = 'AUTHORIZED';
    await transaction.save();

    await oauthTransactionService.markCompleted(transaction.transactionId);

    // Construct secure callback URL (ALE-BE-038)
    const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
      code: rawCode,
      state: transaction.state,
    });

    return {
      consentRequired: false,
      session: sessionPayload,
      user: userPayload,
      transaction,
      code: rawCode,
      state: transaction.state,
      redirectUri: callbackUrl,
    };
  }

  /**
   * Grants consent for requested scopes, records OAuthConsent, and issues authorization code.
   */
  async grantConsent(transactionId: string, ctx: RequestContext = {}) {
    let transaction;
    try {
      transaction = await oauthTransactionService.getTransaction(transactionId);
    } catch (err) {
      // Check if this is a Hosted Login Session (Epic 28)
      const hostedSession = await HostedLoginSession.findOne({
        $or: [{ sessionId: transactionId }, { bootstrapToken: transactionId }],
      });

      if (!hostedSession) {
        throw err;
      }

      if (hostedSession.status === 'COMPLETED') {
        throw new ConflictError('Authorization transaction has already been completed');
      }

      if (!hostedSession.authenticatedUserId) {
        throw new ValidationError('No authenticated user is associated with this transaction');
      }

      const app = await Application.findById(hostedSession.applicationId);
      if (!app || app.status !== 'ACTIVE') {
        throw new NotFoundError('Associated application not found or inactive');
      }

      const scopes = ['openid', 'profile', 'email'];

      // Record user consent in database
      await OAuthConsent.findOneAndUpdate(
        {
          userId: hostedSession.authenticatedUserId,
          applicationId: hostedSession.applicationId,
        },
        {
          userId: hostedSession.authenticatedUserId,
          applicationId: hostedSession.applicationId,
          organizationId: hostedSession.organizationId,
          scopes,
          consentedAt: new Date(),
        },
        { upsert: true, new: true },
      );

      // Generate authorization code
      const { rawCode } = await authorizationCodeService.generateCode({
        clientId: app.clientId,
        applicationId: hostedSession.applicationId,
        organizationId: hostedSession.organizationId,
        userId: hostedSession.authenticatedUserId,
        sessionId: hostedSession.sessionId,
        redirectUri: hostedSession.redirectUri,
        scopes,
        codeChallenge: hostedSession.codeChallenge,
        codeChallengeMethod: hostedSession.codeChallengeMethod,
        ctx,
      });

      hostedSession.status = 'COMPLETED';
      hostedSession.completedAt = new Date();
      await hostedSession.save();

      const destUrl = new URL(hostedSession.redirectUri);
      destUrl.searchParams.set('code', rawCode);
      if (hostedSession.state) {
        destUrl.searchParams.set('state', hostedSession.state);
      }

      return {
        code: rawCode,
        state: hostedSession.state,
        redirectUri: destUrl.toString(),
      };
    }

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Authorization transaction has already been completed');
    }

    if (transaction.authorizationStatus === 'CANCELLED') {
      throw new ForbiddenError('Cannot complete cancelled authorization transaction');
    }

    if (!transaction.userId) {
      throw new ValidationError('No authenticated user is associated with this transaction');
    }

    const app = await Application.findById(transaction.applicationId);
    if (!app || app.status !== 'ACTIVE') {
      throw new NotFoundError('Associated application not found or inactive');
    }

    // Record user consent in database
    await OAuthConsent.findOneAndUpdate(
      {
        userId: transaction.userId,
        applicationId: transaction.applicationId,
      },
      {
        userId: transaction.userId,
        applicationId: transaction.applicationId,
        organizationId: transaction.organizationId || app.organizationId,
        scopes: transaction.scopes,
        consentedAt: new Date(),
      },
      { upsert: true, new: true },
    );

    // Generate authorization code
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: transaction.clientId,
      applicationId: transaction.applicationId,
      organizationId: app.organizationId,
      userId: transaction.userId,
      sessionId: `ses_${transaction.userId.toString()}`,
      redirectUri: transaction.redirectUri,
      scopes: transaction.scopes,
      transactionId: transaction.transactionId,
      codeChallenge: transaction.codeChallenge,
      codeChallengeMethod: transaction.codeChallengeMethod,
      ctx,
    });

    transaction.authorizationStatus = 'AUTHORIZED';
    await transaction.save();

    await oauthTransactionService.markCompleted(transaction.transactionId);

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
   * ALE-BE-038: Completes an authorized transaction and issues an authorization code with callback redirect URL.
   */
  async completeAuthorization(transactionId: string, ctx: RequestContext = {}) {
    return this.grantConsent(transactionId, ctx);
  }

  /**
   * Cancels a hosted authorization transaction.
   */
  async cancelHostedTransaction(transactionId: string) {
    const transaction = await oauthTransactionService.cancelTransaction(transactionId);
    const callbackUrl = this.buildCallbackUrl(transaction.redirectUri, {
      error: 'access_denied',
      error_description: 'User denied authorization',
      state: transaction.state,
    });
    return {
      transactionId: transaction.transactionId,
      status: transaction.authorizationStatus,
      redirectUri: callbackUrl,
    };
  }

  /**
   * Retrieves safe public application info and branding by clientId.
   */
  async getPublicClientInfo(clientId: string) {
    const app = await Application.findOne({ clientId: clientId.trim() });
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application with specified client_id not found', 'invalid_client');
    }

    const org = await Organization.findById(app.organizationId);

    return {
      application: {
        id: app._id.toString(),
        name: app.name,
        slug: app.slug,
        clientId: app.clientId,
        description: app.description,
        branding: app.branding,
      },
      organization: {
        id: org?._id?.toString() || app.organizationId.toString(),
        name: org?.name || 'Alethia Identity',
      },
    };
  }
}

export const oauthService = new OAuthService();

