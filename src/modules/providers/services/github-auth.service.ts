import crypto from 'crypto';
import { Types } from 'mongoose';
import { Application, ApplicationRedirectUri } from '../../applications/models';
import { sessionService } from '../../sessions/services';
import { AuditLog } from '../../audit/models';
import { OAuthTransaction, OAuthConsent, HostedLoginSession } from '../../oauth/models';
import { authorizationCodeService } from '../../oauth/services/authorization-code.service';
import { githubProvider } from '../github/github.provider';
import { providerConfigService } from './provider-config.service';
import { authTransactionService } from './auth-transaction.service';
import { identityResolutionService } from './identity-resolution.service';
import {
  NotFoundError,
  ValidationError,
  ForbiddenError,
} from '../../../shared/errors';
import {
  ProviderConfigurationError,
  ProviderAuthenticationError,
} from '../errors/provider.errors';
import { getLogger } from '../../../config';

export interface InitiateGithubAuthParams {
  applicationId: string;
  oauthTransactionId?: string;
  redirectUri?: string;
  callbackBaseUrl: string;
}

export interface GithubCallbackParams {
  code?: string;
  state?: string;
  error?: string;
  errorDescription?: string;
  callbackBaseUrl: string;
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
}

export class GithubAuthService {
  /**
   * Helper to retrieve and validate GitHub credentials for an application.
   */
  private async getGithubCredentials(applicationId: Types.ObjectId) {
    try {
      const credentials = await providerConfigService.getDecryptedCredentials(applicationId, 'GITHUB');
      if (!credentials.enabled) {
        throw new ProviderConfigurationError('GitHub provider is disabled for this application');
      }
      return credentials;
    } catch (err: unknown) {
      // Fallback to platform-level environment variables if application configuration has not been saved
      if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
        return {
          clientId: process.env.GITHUB_CLIENT_ID,
          clientSecret: process.env.GITHUB_CLIENT_SECRET,
          scopes: ['read:user', 'user:email'],
          enabled: true,
        };
      }
      throw err;
    }
  }

  /**
   * Step 1: Initiate GitHub OAuth transaction and generate authorization URL.
   */
  async initiateGithubAuth(params: InitiateGithubAuthParams): Promise<{
    authorizationUrl: string;
    state: string;
  }> {
    if (!params.applicationId || !Types.ObjectId.isValid(params.applicationId)) {
      throw new ValidationError('Valid applicationId is required');
    }

    const app = await Application.findById(params.applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    if (app.status !== 'ACTIVE') {
      throw new ForbiddenError(`Application is ${app.status.toLowerCase()}`);
    }

    // Rule: Application must have GITHUB enabled in its authMethods
    if (!app.authMethods.includes('GITHUB')) {
      throw new ForbiddenError('GitHub authentication is not enabled for this application');
    }

    // Validate that client app's redirectUri (if provided) is registered
    if (params.redirectUri) {
      const registeredUri = await ApplicationRedirectUri.findOne({
        applicationId: app._id,
        uri: params.redirectUri,
      });

      if (!registeredUri) {
        throw new ValidationError('The specified redirect_uri is not registered for this application');
      }
    }

    // Retrieve decrypted GitHub OAuth credentials
    const credentials = await this.getGithubCredentials(app._id);

    // Create secure authentication transaction
    const transaction = await authTransactionService.createTransaction({
      provider: 'GITHUB',
      applicationId: app._id,
      oauthTransactionId: params.oauthTransactionId,
      redirectUri: params.redirectUri,
    });

    const alethiaCallbackUrl = `${params.callbackBaseUrl}/api/v1/auth/github/callback`;

    const authorizationUrl = await githubProvider.getAuthorizationUrl({
      clientId: credentials.clientId,
      redirectUri: alethiaCallbackUrl,
      state: transaction.state,
      scopes: credentials.scopes,
    });

    // Audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'GITHUB_AUTHORIZATION_STARTED',
      applicationId: app._id,
      organizationId: app.organizationId,
      status: 'SUCCESS',
      metadata: {
        provider: 'GITHUB',
        state: transaction.state,
      },
    }).catch(() => {});

    return {
      authorizationUrl,
      state: transaction.state,
    };
  }

  /**
   * Step 2: Handle authorization code callback, exchange tokens, resolve identity, and establish session.
   */
  async handleGithubCallback(params: GithubCallbackParams): Promise<{
    session: {
      sessionId: string;
      expiresAt: Date;
    };
    user: {
      id: string;
      email?: string;
      displayName?: string;
      avatarUrl?: string;
    };
    redirectUri?: string;
  }> {
    const logger = getLogger();

    if (params.error) {
      await AuditLog.create({
        eventId: crypto.randomUUID(),
        eventType: 'GITHUB_AUTHENTICATION_FAILED',
        status: 'FAILURE',
        urc: params.urc,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        metadata: {
          provider: 'GITHUB',
          error: params.error,
          errorDescription: params.errorDescription,
        },
      }).catch(() => {});

      throw new ProviderAuthenticationError(
        params.errorDescription || `GitHub returned error: ${params.error}`,
      );
    }

    if (!params.code) {
      throw new ValidationError('Authorization code is missing from callback');
    }

    // 1. Validate and atomically consume transaction state (CSRF / Replay protection)
    const transaction = await authTransactionService.validateAndConsumeTransaction(
      params.state,
      'GITHUB',
    );

    const app = await Application.findById(transaction.applicationId);
    if (!app || app.status !== 'ACTIVE') {
      throw new ForbiddenError('Application is inactive or not found');
    }

    // 2. Retrieve decrypted GitHub credentials
    const credentials = await this.getGithubCredentials(app._id);

    // 3. Exchange authorization code server-side for GitHub tokens
    const alethiaCallbackUrl = `${params.callbackBaseUrl}/api/v1/auth/github/callback`;
    const tokens = await githubProvider.exchangeCode({
      code: params.code,
      clientId: credentials.clientId,
      clientSecret: credentials.clientSecret,
      redirectUri: alethiaCallbackUrl,
    });

    // 4. Retrieve external user profile from GitHub
    const profile = await githubProvider.getUserProfile({
      accessToken: tokens.accessToken,
      tokenResponse: tokens,
    });

    // 5. Resolve or link user identity via IdentityResolutionService
    const { user } = await identityResolutionService.resolveExternalIdentity(profile, {
      applicationId: app._id,
      organizationId: app.organizationId,
      urc: params.urc,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    // 6. Establish centralized Alethia session (ALE-BE-051)
    const session = await sessionService.createSession({
      userId: user._id,
      user,
      applicationId: app._id,
      organizationId: app.organizationId,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      ctx: {
        urc: params.urc,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
      },
    });

    // 7. Audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'GITHUB_AUTHENTICATION_SUCCESS',
      userId: user._id,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: params.urc,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: 'GITHUB',
        providerUserId: profile.providerUserId,
        sessionId: session.sessionId,
      },
    }).catch(() => {});

    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'OAUTH_LOGIN',
      userId: user._id,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: params.urc,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: 'GITHUB',
        providerUserId: profile.providerUserId,
        sessionId: session.sessionId,
      },
    }).catch(() => {});

    logger.info(
      {
        userId: user._id,
        applicationId: app._id,
        provider: 'GITHUB',
        sessionId: session.sessionId,
      },
      '[GithubAuthService] GitHub authentication completed successfully',
    );

    // If linked to an OAuth authorization transaction, evaluate consent and construct OAuth redirect
    if (transaction.oauthTransactionId) {
      const oauthTx = await OAuthTransaction.findOne({
        transactionId: transaction.oauthTransactionId,
      });

      if (oauthTx) {
        oauthTx.userId = user._id;
        oauthTx.authenticationStatus = 'AUTHENTICATED';
        oauthTx.authorizationStatus = 'AUTHORIZED';
        await oauthTx.save();

        const consent = await OAuthConsent.findOne({
          userId: user._id,
          applicationId: app._id,
        });

        const hasConsentedAllScopes =
          consent && oauthTx.scopes.every((s) => consent.scopes.includes(s));

        const frontendBaseUrl = (process.env.FRONTEND_URL || 'http://localhost:3000').replace(/\/+$/, '');

        if (!hasConsentedAllScopes) {
          // Direct user to GitHub/Google-style consent page
          return {
            session: {
              sessionId: session.sessionId,
              expiresAt: session.expiresAt,
            },
            user: {
              id: user._id.toString(),
              email: user.email,
              displayName: user.displayName,
              avatarUrl: user.avatarUrl,
            },
            redirectUri: `${frontendBaseUrl}/oauth/authorize?transaction_id=${encodeURIComponent(oauthTx.transactionId)}&consent_required=true`,
          };
        }

        // Already consented: issue authorization code and redirect to application callback
        const { rawCode } = await authorizationCodeService.generateCode({
          clientId: oauthTx.clientId,
          applicationId: oauthTx.applicationId,
          organizationId: app.organizationId,
          userId: user._id,
          sessionId: session.sessionId,
          redirectUri: oauthTx.redirectUri,
          scopes: oauthTx.scopes,
          transactionId: oauthTx.transactionId,
          codeChallenge: oauthTx.codeChallenge,
          codeChallengeMethod: oauthTx.codeChallengeMethod,
          ctx: {
            urc: params.urc,
            ipAddress: params.ipAddress,
            userAgent: params.userAgent,
          },
        });

        oauthTx.authorizationStatus = 'COMPLETED';
        await oauthTx.save();

        const destUrl = new URL(oauthTx.redirectUri);
        destUrl.searchParams.set('code', rawCode);
        if (oauthTx.state) destUrl.searchParams.set('state', oauthTx.state);

        return {
          session: {
            sessionId: session.sessionId,
            expiresAt: session.expiresAt,
          },
          user: {
            id: user._id.toString(),
            email: user.email,
            displayName: user.displayName,
            avatarUrl: user.avatarUrl,
          },
          redirectUri: destUrl.toString(),
        };
      }

      // Check if linked to a Hosted Login Session (Epic 28)
      const hostedSession = await HostedLoginSession.findOne({
        $or: [
          { sessionId: transaction.oauthTransactionId },
          { bootstrapToken: transaction.oauthTransactionId },
        ],
      });

      if (hostedSession && hostedSession.status !== 'COMPLETED') {
        hostedSession.authenticatedUserId = user._id;
        await hostedSession.save();

        const consent = await OAuthConsent.findOne({
          userId: user._id,
          applicationId: app._id,
        });

        const scopes = ['openid', 'profile', 'email'];
        const hasConsentedAllScopes =
          consent && scopes.every((s) => consent.scopes.includes(s));

        const frontendBaseUrl = (process.env.FRONTEND_URL || 'http://localhost:3000').replace(/\/+$/, '');

        if (!hasConsentedAllScopes) {
          // Direct user to consent screen preserving bootstrapToken
          return {
            session: {
              sessionId: session.sessionId,
              expiresAt: session.expiresAt,
            },
            user: {
              id: user._id.toString(),
              email: user.email,
              displayName: user.displayName,
              avatarUrl: user.avatarUrl,
            },
            redirectUri: `${frontendBaseUrl}/oauth/authorize?token=${encodeURIComponent(hostedSession.bootstrapToken)}&consent_required=true`,
          };
        }

        // Already consented: issue authorization code and redirect to application callback
        const { rawCode } = await authorizationCodeService.generateCode({
          clientId: app.clientId,
          applicationId: app._id,
          organizationId: app.organizationId,
          userId: user._id,
          sessionId: session.sessionId,
          redirectUri: hostedSession.redirectUri,
          scopes,
          codeChallenge: hostedSession.codeChallenge,
          codeChallengeMethod: hostedSession.codeChallengeMethod,
          ctx: {
            urc: params.urc,
            ipAddress: params.ipAddress,
            userAgent: params.userAgent,
          },
        });

        hostedSession.status = 'COMPLETED';
        hostedSession.completedAt = new Date();
        hostedSession.authenticatedUserId = user._id;
        await hostedSession.save();

        const destUrl = new URL(hostedSession.redirectUri);
        destUrl.searchParams.set('code', rawCode);
        if (hostedSession.state) destUrl.searchParams.set('state', hostedSession.state);

        return {
          session: {
            sessionId: session.sessionId,
            expiresAt: session.expiresAt,
          },
          user: {
            id: user._id.toString(),
            email: user.email,
            displayName: user.displayName,
            avatarUrl: user.avatarUrl,
          },
          redirectUri: destUrl.toString(),
        };
      }
    }

    return {
      session: {
        sessionId: session.sessionId,
        expiresAt: session.expiresAt,
      },
      user: {
        id: user._id.toString(),
        email: user.email,
        displayName: user.displayName,
        avatarUrl: user.avatarUrl,
      },
      redirectUri: transaction.redirectUri,
    };
  }
}

export const githubAuthService = new GithubAuthService();
