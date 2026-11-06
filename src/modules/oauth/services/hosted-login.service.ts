import crypto from 'crypto';
import { Types } from 'mongoose';
import {
  HostedLoginSession,
} from '../models/hosted-login-session.model';
import { Application, ApplicationRedirectUri } from '../../applications/models';
import { Organization } from '../../organizations/models';
import { User } from '../../identity/models';
import { authorizationCodeService } from './authorization-code.service';
import { applicationAuthorizationService } from '../../applications/services/application-authorization.service';
import { auditService } from '../../audit/services/audit.service';
import { getConfig, getLogger } from '../../../config';
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
} from '../../../shared/errors';
import { ApplicationPrincipal } from '../../../middleware/application-token.middleware';
import { RequestContext } from '../../providers/types';

export interface CreateHostedSessionInput {
  redirect_uri: string;
  state: string;
  code_challenge?: string;
  code_challenge_method?: 'S256' | 'plain';
}

export class HostedLoginService {
  /**
   * ALE-BE-087: Create a server-side hosted-login session initiated by an application backend.
   * Authenticated via application access token (client_credentials).
   */
  async createSession(
    principal: ApplicationPrincipal,
    input: CreateHostedSessionInput,
    ctx: RequestContext = {},
  ): Promise<{ session_id: string; login_url: string; expires_in: number }> {
    const logger = getLogger();

    if (!input.redirect_uri || typeof input.redirect_uri !== 'string') {
      throw new BadRequestError('redirect_uri is required');
    }
    if (!input.state || typeof input.state !== 'string') {
      throw new BadRequestError('state is required');
    }

    const appObjectId = new Types.ObjectId(principal.applicationId);

    // Validate redirect URI against application's registered redirect URIs
    const registeredUri = await ApplicationRedirectUri.findOne({
      applicationId: appObjectId,
      uri: input.redirect_uri.trim(),
    });

    if (!registeredUri) {
      logger.warn(
        { applicationId: principal.applicationId, redirect_uri: input.redirect_uri },
        '[HostedLoginService] Unregistered redirect URI rejected',
      );
      throw new BadRequestError('Invalid or unregistered redirect_uri');
    }

    // Generate cryptographically secure bootstrap token (ALE-BE-088)
    const bootstrapToken = `hl_${crypto.randomBytes(32).toString('hex')}`;
    const sessionId = `hl_sess_${crypto.randomBytes(16).toString('hex')}`;
    const ttlSeconds = 1800; // 30 minutes maximum
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    const session = await HostedLoginSession.create({
      sessionId,
      applicationId: appObjectId,
      organizationId: new Types.ObjectId(principal.organizationId),
      redirectUri: input.redirect_uri.trim(),
      state: input.state.trim(),
      codeChallenge: input.code_challenge?.trim(),
      codeChallengeMethod: input.code_challenge_method || 'S256',
      bootstrapToken,
      status: 'PENDING',
      expiresAt,
    });

    await auditService.record({
      eventType: 'HOSTED_LOGIN_STARTED',
      category: 'OAUTH',
      severity: 'LOW',
      status: 'SUCCESS',
      organizationId: session.organizationId,
      applicationId: session.applicationId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: {
        sessionId: session.sessionId,
        clientId: principal.clientId,
        redirectUri: session.redirectUri,
      },
    });

    const config = getConfig();
    const frontendUrl = (config.FRONTEND_URL || 'http://localhost:5173').replace(/\/+$/, '');
    const loginUrl = `${frontendUrl}/hosted-login?token=${bootstrapToken}`;

    return {
      session_id: session.sessionId,
      login_url: loginUrl,
      expires_in: ttlSeconds,
    };
  }

  /**
   * ALE-BE-089: Resolves safe application and organization configuration for hosted login frontend.
   * Single-use/short-lived token bound to a specific transaction.
   */
  async getBootstrapConfig(bootstrapToken: string) {
    if (!bootstrapToken || typeof bootstrapToken !== 'string') {
      throw new BadRequestError('Bootstrap token is required');
    }

    const session = await HostedLoginSession.findOne({
      bootstrapToken,
    });

    if (!session) {
      throw new NotFoundError('Hosted login session not found');
    }

    if (session.status !== 'PENDING' || session.expiresAt.getTime() <= Date.now()) {
      await auditService.record({
        eventType: 'HOSTED_LOGIN_EXPIRED',
        category: 'OAUTH',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: session.organizationId,
        applicationId: session.applicationId,
        metadata: { sessionId: session.sessionId, status: session.status },
      });
      throw new ForbiddenError('Hosted login session has expired or was already completed');
    }

    const [app, org] = await Promise.all([
      Application.findById(session.applicationId),
      Organization.findById(session.organizationId),
    ]);

    if (!app || app.status !== 'ACTIVE' || !org || org.status !== 'ACTIVE') {
      throw new ForbiddenError('Application or organization is inactive');
    }

    return {
      session: {
        id: session.sessionId,
        redirectUri: session.redirectUri,
        state: session.state,
      },
      application: {
        id: app._id.toString(),
        name: app.name,
        slug: app.slug,
        description: app.description,
        clientId: app.clientId,
      },
      organization: {
        name: org.name,
        slug: org.slug,
      },
      authentication: {
        password: app.authMethods.includes('PASSWORD'),
        google: app.authMethods.includes('GOOGLE'),
        github: app.authMethods.includes('GITHUB'),
      },
      accessPolicy: app.accessPolicy || { type: 'PUBLIC' },
    };
  }

  /**
   * ALE-BE-096: Complete hosted login flow, evaluating policy and issuing authorization code.
   */
  async completeHostedLogin(
    bootstrapToken: string,
    userId: string,
    options: {
      invitationToken?: string;
      ctx?: RequestContext;
    } = {},
  ) {
    const session = await HostedLoginSession.findOne({
      bootstrapToken,
    });

    if (!session) {
      throw new NotFoundError('Hosted login session not found');
    }

    if (session.status !== 'PENDING' || session.expiresAt.getTime() <= Date.now()) {
      throw new ForbiddenError('Hosted login session has expired or was already completed');
    }

    const [app, org, user] = await Promise.all([
      Application.findById(session.applicationId),
      Organization.findById(session.organizationId),
      User.findById(userId),
    ]);

    if (!app || app.status !== 'ACTIVE' || !org || org.status !== 'ACTIVE') {
      throw new ForbiddenError('Application or organization is inactive');
    }

    if (!user || user.status !== 'ACTIVE') {
      throw new ForbiddenError('User account is suspended or inactive');
    }

    // 1. Evaluate application authorization and JIT provisioning
    const authResult = await applicationAuthorizationService.evaluateAndAuthorize({
      userId: user._id,
      applicationId: app._id,
      email: user.email,
      invitationToken: options.invitationToken,
      ctx: options.ctx,
    });

    if (!authResult.allowed) {
      throw new ForbiddenError(authResult.message || 'Access denied by application policy');
    }

    // 2. Mark session completed
    session.status = 'COMPLETED';
    session.completedAt = new Date();
    session.authenticatedUserId = user._id;
    await session.save();

    // 3. Issue Authorization Code
    const { rawCode } = await authorizationCodeService.generateCode({
      clientId: app.clientId,
      applicationId: app._id,
      organizationId: org._id,
      userId: user._id,
      sessionId: session.sessionId,
      redirectUri: session.redirectUri,
      scopes: ['openid', 'profile', 'email'],
      codeChallenge: session.codeChallenge,
      codeChallengeMethod: session.codeChallengeMethod,
      ttlSeconds: 60,
      ctx: options.ctx,
    });

    const redirectUrl = `${session.redirectUri}?code=${rawCode}&state=${encodeURIComponent(
      session.state,
    )}`;

    return {
      code: rawCode,
      state: session.state,
      redirect_uri: session.redirectUri,
      redirect_url: redirectUrl,
    };
  }
}

export const hostedLoginService = new HostedLoginService();
