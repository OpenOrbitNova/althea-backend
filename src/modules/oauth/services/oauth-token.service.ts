import crypto from 'crypto';
import { Application, ApplicationUser } from '../../applications/models';
import { Organization } from '../../organizations/models';
import { User } from '../../identity/models';
import { Session, ApplicationSession } from '../../sessions/models';
import { RefreshToken } from '../../tokens/models/refresh-token.model';
import { OAuthTransaction } from '../models/oauth-transaction.model';
import { authorizationCodeService } from './authorization-code.service';
import { accessTokenService } from './access-token.service';
import { idTokenService } from './id-token.service';
import { tokenService } from '../../tokens/services/token.service';
import { TokenRequestValidator, ValidatedTokenRequest } from '../validators/token-request.validator';
import { TokenRequestParams, TokenResponseDto } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { AuditLog } from '../../audit/models';
import { auditService } from '../../audit/services/audit.service';
import { getLogger } from '../../../config';
import { RequestContext } from '../../providers/types';
import { verifyPassword } from '../../../infrastructure/crypto';
import { decrypt } from '../../../infrastructure/crypto/encryption';

export class OAuthTokenService {
  /**
   * ALE-BE-039 & ALE-BE-042: Exchange authorization code or refresh token for tokens.
   */
  async exchangeToken(
    params: TokenRequestParams,
    ctx: RequestContext = {},
  ): Promise<TokenResponseDto> {
    const validated = TokenRequestValidator.validate(params);

    if (validated.grantType === 'refresh_token') {
      return this.handleRefreshTokenGrant(validated, ctx);
    }

    if (validated.grantType === 'client_credentials') {
      return this.handleClientCredentialsGrant(validated, ctx);
    }

    return this.handleAuthorizationCodeGrant(validated, ctx);
  }

  private async resolveUser(userId: any) {
    try {
      const portalUser = await User.findById(userId);
      if (portalUser) {
        return {
          _id: portalUser._id,
          id: portalUser._id.toString(),
          email: portalUser.email,
          displayName:
            portalUser.displayName ||
            portalUser.username ||
            (portalUser.email ? portalUser.email.split('@')[0] : 'User'),
          firstName: portalUser.firstName,
          lastName: portalUser.lastName,
          username: portalUser.username,
          emailVerified: portalUser.emailVerified,
          status: portalUser.status,
        };
      }
    } catch {
      // ignore
    }

    try {
      const appUser = await ApplicationUser.findById(userId);
      if (appUser) {
        return {
          _id: appUser._id,
          id: appUser._id.toString(),
          email: appUser.email,
          displayName:
            appUser.profile?.displayName ||
            [appUser.profile?.firstName, appUser.profile?.lastName].filter(Boolean).join(' ') ||
            (appUser.email ? appUser.email.split('@')[0] : 'User'),
          firstName: appUser.profile?.firstName,
          lastName: appUser.profile?.lastName,
          emailVerified: appUser.emailVerified,
          status: appUser.status,
        };
      }
    } catch {
      // ignore
    }

    return null;
  }

  private async handleAuthorizationCodeGrant(
    validated: Extract<ValidatedTokenRequest, { grantType: 'authorization_code' }>,
    ctx: RequestContext,
  ): Promise<TokenResponseDto> {
    const logger = getLogger();

    // 1. Validate client application
    const app = await Application.findOne({ clientId: validated.clientId });
    if (!app || app.status === 'DEACTIVATED') {
      logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Client not found or deactivated');
      throw new OAuthProtocolError('invalid_client', 'Client application not found');
    }

    if (app.status !== 'ACTIVE') {
      logger.warn({ clientId: validated.clientId, status: app.status }, '[OAuthTokenService] Application inactive');
      throw new OAuthProtocolError('unauthorized_client', `Application is ${app.status.toLowerCase()}`);
    }

    // 2. Validate tenant organization
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      logger.warn({ organizationId: app.organizationId }, '[OAuthTokenService] Organization inactive');
      throw new OAuthProtocolError('unauthorized_client', 'Application belongs to an inactive organization');
    }

    // 3. Validate and atomically consume authorization code
    let codeDoc;
    try {
      codeDoc = await authorizationCodeService.validateAndConsumeCode({
        rawCode: validated.code,
        clientId: validated.clientId,
        redirectUri: validated.redirectUri,
        applicationId: app._id,
        organizationId: org._id,
        codeVerifier: validated.codeVerifier,
        ctx,
      });
    } catch (err: unknown) {
      if (err instanceof OAuthProtocolError) {
        throw err;
      }
      const message = err instanceof Error ? err.message : 'Invalid authorization code';
      throw new OAuthProtocolError('invalid_grant', message);
    }

    // 4. Validate associated user status
    const user = await this.resolveUser(codeDoc.userId);
    if (!user || user.status !== 'ACTIVE') {
      logger.warn({ userId: codeDoc.userId, status: user?.status }, '[OAuthTokenService] User inactive or disabled');
      throw new OAuthProtocolError('invalid_grant', 'Associated user account is disabled or suspended');
    }

    // 5. Retrieve authorization transaction to extract nonce if present
    let nonce: string | undefined;
    if (codeDoc.transactionId) {
      const tx = await OAuthTransaction.findOne({ transactionId: codeDoc.transactionId });
      if (tx?.nonce) {
        nonce = tx.nonce;
      }
    }

    // Resolve decrypted client secret for symmetric token signing
    let clientSecret: string | undefined;
    if (app.encryptedClientSecret) {
      try {
        clientSecret = decrypt(app.encryptedClientSecret);
      } catch {
        // fallback to RS256 if decryption fails
      }
    }

    // 6. Generate Access Token (ALE-BE-040)
    const { accessToken, expiresIn } = await accessTokenService.generateAccessToken({
      userId: user._id,
      clientId: app.clientId,
      applicationId: app._id,
      organizationId: app.organizationId,
      scopes: codeDoc.scopes,
      clientSecret,
      user,
    });

    // 7. Generate ID Token if scopes include 'openid' (ALE-BE-041)
    let idToken: string | undefined;
    if (codeDoc.scopes.includes('openid')) {
      idToken = await idTokenService.generateIdToken({
        user,
        clientId: app.clientId,
        clientSecret,
        scopes: codeDoc.scopes,
        nonce,
        authTime: codeDoc.createdAt,
      });
    }

    // 8. Generate Refresh Token if scopes include 'offline_access' (ALE-BE-047)
    let rawRefreshToken: string | undefined;
    if (codeDoc.scopes.includes('offline_access')) {
      const refreshResult = await tokenService.issueRefreshToken({
        userId: user._id,
        applicationId: app._id,
        organizationId: app.organizationId,
        sessionId: codeDoc.sessionId,
        scopes: codeDoc.scopes,
      });
      rawRefreshToken = refreshResult.rawRefreshToken;
    }

    // 9. Audit log (NEVER log raw tokens or codes)
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'TOKEN_ISSUED',
      userId: user._id,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        clientId: app.clientId,
        scopes: codeDoc.scopes,
        hasIdToken: Boolean(idToken),
        hasRefreshToken: Boolean(rawRefreshToken),
        expiresIn,
      },
    });

    logger.info(
      {
        clientId: app.clientId,
        userId: user._id,
        hasIdToken: Boolean(idToken),
        hasRefreshToken: Boolean(rawRefreshToken),
      },
      '[OAuthTokenService] Tokens issued successfully',
    );

    // 10. Format standards-compliant token response (ALE-BE-042)
    const responseDto: TokenResponseDto = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: expiresIn,
      scope: codeDoc.scopes.join(' '),
    };

    if (idToken) {
      responseDto.id_token = idToken;
    }
    if (rawRefreshToken) {
      responseDto.refresh_token = rawRefreshToken;
    }

    return responseDto;
  }

  /**
   * ALE-BE-085: Handle client_credentials grant type for application backend authentication.
   * Authenticates client application using clientId and clientSecret.
   * Emits application access token with maximum 30 min lifetime (default 15 mins).
   */
  private async handleClientCredentialsGrant(
    validated: Extract<ValidatedTokenRequest, { grantType: 'client_credentials' }>,
    ctx: RequestContext,
  ): Promise<TokenResponseDto> {
    const logger = getLogger();

    // 1. Find application by clientId
    const app = await Application.findOne({ clientId: validated.clientId });
    if (!app || app.status === 'DEACTIVATED') {
      logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Client not found or deactivated');
      await auditService.record({
        eventType: 'APPLICATION_TOKEN_REJECTED',
        category: 'APPLICATIONS',
        severity: 'MEDIUM',
        status: 'FAILURE',
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { clientId: validated.clientId, reason: 'Client not found or deactivated' },
      });
      throw new OAuthProtocolError('invalid_client', 'Client application not found');
    }

    if (app.status !== 'ACTIVE') {
      logger.warn({ clientId: validated.clientId, status: app.status }, '[OAuthTokenService] Application inactive');
      await auditService.record({
        eventType: 'APPLICATION_TOKEN_REJECTED',
        category: 'APPLICATIONS',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { clientId: validated.clientId, status: app.status },
      });
      throw new OAuthProtocolError('unauthorized_client', `Application is ${app.status.toLowerCase()}`);
    }

    // 2. Validate tenant organization
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      logger.warn({ organizationId: app.organizationId }, '[OAuthTokenService] Organization inactive');
      await auditService.record({
        eventType: 'APPLICATION_TOKEN_REJECTED',
        category: 'APPLICATIONS',
        severity: 'MEDIUM',
        status: 'FAILURE',
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { clientId: validated.clientId, reason: 'Organization inactive' },
      });
      throw new OAuthProtocolError('unauthorized_client', 'Application belongs to an inactive organization');
    }

    // 3. Verify client_secret against Argon2id hash
    const isValidSecret = await verifyPassword(app.clientSecretHash, validated.clientSecret);
    if (!isValidSecret) {
      logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Invalid client credentials');
      await auditService.record({
        eventType: 'APPLICATION_TOKEN_REJECTED',
        category: 'APPLICATIONS',
        severity: 'HIGH',
        status: 'FAILURE',
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { clientId: validated.clientId, reason: 'Invalid client credentials' },
      });
      throw new OAuthProtocolError('invalid_client', 'Invalid client credentials');
    }

    // 4. Issue application access token (15 mins default, max 30 mins)
    const scopes = validated.scope
      ? validated.scope.split(' ').filter(Boolean)
      : ['hosted_login:initiate', 'application:read'];

    const tokenResult = await accessTokenService.generateApplicationToken({
      applicationId: app._id.toString(),
      organizationId: org._id.toString(),
      clientId: app.clientId,
      scopes,
      ttlSeconds: 900,
    });

    // 5. Audit token issuance
    await auditService.record({
      eventType: 'APPLICATION_TOKEN_ISSUED',
      category: 'APPLICATIONS',
      severity: 'LOW',
      status: 'SUCCESS',
      organizationId: org._id,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: {
        clientId: app.clientId,
        scopes,
        expiresIn: tokenResult.expiresIn,
      },
    });

    return {
      access_token: tokenResult.accessToken,
      token_type: 'Bearer',
      expires_in: tokenResult.expiresIn,
      scope: scopes.join(' '),
    };
  }

  private async handleRefreshTokenGrant(
    validated: Extract<ValidatedTokenRequest, { grantType: 'refresh_token' }>,
    ctx: RequestContext,
  ): Promise<TokenResponseDto> {
    const logger = getLogger();

    // 1. Validate client application
    const app = await Application.findOne({ clientId: validated.clientId });
    if (!app || app.status === 'DEACTIVATED') {
      logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Client not found or deactivated');
      throw new OAuthProtocolError('invalid_client', 'Client application not found');
    }

    if (app.status !== 'ACTIVE') {
      logger.warn({ clientId: validated.clientId, status: app.status }, '[OAuthTokenService] Application inactive');
      throw new OAuthProtocolError('unauthorized_client', `Application is ${app.status.toLowerCase()}`);
    }

    // Validate client secret if provided
    if (validated.clientSecret) {
      const isMatch = await verifyPassword(app.clientSecretHash, validated.clientSecret);
      if (!isMatch) {
        logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Client secret verification failed');
        throw new OAuthProtocolError('invalid_client', 'Invalid client credentials');
      }
    }

    // 2. Validate tenant organization
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      logger.warn({ organizationId: app.organizationId }, '[OAuthTokenService] Organization inactive');
      throw new OAuthProtocolError('unauthorized_client', 'Application belongs to an inactive organization');
    }

    // 3. Lookup refresh token by SHA-256 hash
    const tokenHash = crypto.createHash('sha256').update(validated.refreshToken).digest('hex');
    const tokenDoc = await RefreshToken.findOne({ tokenHash });
    if (!tokenDoc) {
      logger.warn('[OAuthTokenService] Refresh token not found');
      throw new OAuthProtocolError('invalid_grant', 'Invalid refresh token');
    }

    // 4. ALE-BE-050: Reuse Detection / Replay Attack Handling
    if (tokenDoc.status === 'USED') {
      logger.warn(
        { familyId: tokenDoc.familyId, tokenId: tokenDoc.tokenId, userId: tokenDoc.userId },
        '[OAuthTokenService] Refresh token reuse detected! Invalidating entire family and active session.',
      );

      // Invalidate entire family immediately
      await RefreshToken.updateMany(
        { familyId: tokenDoc.familyId },
        { status: 'REVOKED', revokedAt: new Date() },
      );

      // Invalidate associated sessions
      if (tokenDoc.sessionId) {
        await Session.updateMany(
          { sessionId: tokenDoc.sessionId },
          { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'Refresh token reuse detected' },
        );
        await ApplicationSession.updateMany(
          { sessionId: tokenDoc.sessionId },
          { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'Refresh token reuse detected' },
        );
      }

      // Emit high-priority audit event
      await AuditLog.create({
        eventId: crypto.randomUUID(),
        eventType: 'REFRESH_TOKEN_REUSE_DETECTED',
        userId: tokenDoc.userId,
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        status: 'FAILURE',
        metadata: {
          clientId: app.clientId,
          familyId: tokenDoc.familyId,
          tokenId: tokenDoc.tokenId,
        },
      });

      throw new OAuthProtocolError('invalid_grant', 'Refresh token reuse detected. Please re-authenticate.');
    }

    // 5. Revocation and Expiration checks
    if (tokenDoc.status === 'REVOKED') {
      logger.warn({ tokenId: tokenDoc.tokenId }, '[OAuthTokenService] Attempt to use revoked refresh token');
      throw new OAuthProtocolError('invalid_grant', 'Refresh token has been revoked');
    }

    if (tokenDoc.isExpired()) {
      logger.warn({ tokenId: tokenDoc.tokenId }, '[OAuthTokenService] Attempt to use expired refresh token');
      tokenDoc.status = 'EXPIRED';
      await tokenDoc.save();
      throw new OAuthProtocolError('invalid_grant', 'Refresh token has expired');
    }

    if (tokenDoc.status !== 'ACTIVE') {
      throw new OAuthProtocolError('invalid_grant', 'Invalid refresh token');
    }

    // 6. Application and Tenant Isolation checks (WILD-018)
    if (tokenDoc.applicationId.toString() !== app._id.toString()) {
      logger.warn(
        { tokenAppId: tokenDoc.applicationId, reqAppId: app._id },
        '[OAuthTokenService] Cross-application refresh token exchange rejected',
      );
      throw new OAuthProtocolError('invalid_grant', 'Refresh token was not issued for this application');
    }

    if (tokenDoc.organizationId && tokenDoc.organizationId.toString() !== org._id.toString()) {
      logger.warn(
        { tokenOrgId: tokenDoc.organizationId, reqOrgId: org._id },
        '[OAuthTokenService] Cross-tenant refresh token exchange rejected',
      );
      throw new OAuthProtocolError('invalid_grant', 'Refresh token was not issued for this tenant');
    }

    // 7. Validate associated user
    const user = await this.resolveUser(tokenDoc.userId);
    if (!user || user.status !== 'ACTIVE') {
      logger.warn({ userId: tokenDoc.userId, status: user?.status }, '[OAuthTokenService] User inactive or disabled');
      throw new OAuthProtocolError('invalid_grant', 'Associated user account is disabled or suspended');
    }

    // 8. Validate associated session
    if (tokenDoc.sessionId) {
      const session = await Session.findOne({ sessionId: tokenDoc.sessionId });
      if (session && session.status !== 'ACTIVE') {
        logger.warn({ sessionId: tokenDoc.sessionId, status: session.status }, '[OAuthTokenService] Session revoked or expired');
        throw new OAuthProtocolError('invalid_grant', 'Associated session is inactive or revoked');
      }
      const appSession = await ApplicationSession.findOne({ sessionId: tokenDoc.sessionId });
      if (appSession && appSession.status !== 'ACTIVE') {
        logger.warn({ sessionId: tokenDoc.sessionId, status: appSession.status }, '[OAuthTokenService] App session revoked or expired');
        throw new OAuthProtocolError('invalid_grant', 'Associated session is inactive or revoked');
      }
    }

    // 9. Evaluate scopes (RFC 6749 Section 6 - downscoping)
    const originalScopes = tokenDoc.scopes || [];
    let effectiveScopes: string[];
    if (validated.scope) {
      const requestedScopes = validated.scope.split(' ').map((s) => s.trim()).filter(Boolean);
      const isSubset = requestedScopes.every((s) => originalScopes.includes(s));
      if (!isSubset) {
        throw new OAuthProtocolError('invalid_scope', 'Requested scope exceeds originally granted scopes');
      }
      effectiveScopes = requestedScopes;
    } else {
      effectiveScopes = originalScopes;
    }

    // 10. ALE-BE-049: Atomic Single-Use Rotation
    const consumedToken = await RefreshToken.findOneAndUpdate(
      { _id: tokenDoc._id, status: 'ACTIVE' },
      { $set: { status: 'USED', lastUsedAt: new Date() } },
      { new: true },
    );

    if (!consumedToken) {
      // Concurrent race condition -> suspected reuse / collision!
      logger.warn({ familyId: tokenDoc.familyId }, '[OAuthTokenService] Concurrent refresh token consumption detected');
      await RefreshToken.updateMany(
        { familyId: tokenDoc.familyId },
        { status: 'REVOKED', revokedAt: new Date() },
      );
      if (tokenDoc.sessionId) {
        await Session.updateMany(
          { sessionId: tokenDoc.sessionId },
          { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'Refresh token reuse detected' },
        );
        await ApplicationSession.updateMany(
          { sessionId: tokenDoc.sessionId },
          { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'Refresh token reuse detected' },
        );
      }
      await AuditLog.create({
        eventId: crypto.randomUUID(),
        eventType: 'REFRESH_TOKEN_REUSE_DETECTED',
        userId: tokenDoc.userId,
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        status: 'FAILURE',
        metadata: {
          clientId: app.clientId,
          familyId: tokenDoc.familyId,
          tokenId: tokenDoc.tokenId,
          reason: 'concurrent_consumption',
        },
      });
      throw new OAuthProtocolError('invalid_grant', 'Refresh token reuse detected. Please re-authenticate.');
    }

    // 11. Issue rotated refresh token in the same family
    const refreshResult = await tokenService.issueRefreshToken({
      userId: user._id,
      applicationId: app._id,
      organizationId: app.organizationId,
      sessionId: tokenDoc.sessionId,
      familyId: tokenDoc.familyId,
      scopes: effectiveScopes,
    });

    consumedToken.replacedByTokenId = refreshResult.tokenDoc.tokenId;
    await consumedToken.save();

    // Resolve decrypted client secret for symmetric token signing
    let clientSecret: string | undefined;
    if (app.encryptedClientSecret) {
      try {
        clientSecret = decrypt(app.encryptedClientSecret);
      } catch {
        // fallback
      }
    }

    // 12. Issue new Access Token
    const { accessToken, expiresIn } = await accessTokenService.generateAccessToken({
      userId: user._id,
      clientId: app.clientId,
      applicationId: app._id,
      organizationId: app.organizationId,
      scopes: effectiveScopes,
      clientSecret,
      user,
    });

    // 13. Issue new ID Token if openid is in effectiveScopes
    let idToken: string | undefined;
    if (effectiveScopes.includes('openid')) {
      idToken = await idTokenService.generateIdToken({
        user,
        clientId: app.clientId,
        clientSecret,
        scopes: effectiveScopes,
        authTime: tokenDoc.createdAt || tokenDoc.issuedAt,
      });
    }

    // 14. Emit audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'TOKEN_REFRESHED',
      userId: user._id,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        clientId: app.clientId,
        scopes: effectiveScopes,
        familyId: tokenDoc.familyId,
        hasIdToken: Boolean(idToken),
        hasRefreshToken: true,
        expiresIn,
      },
    });

    logger.info(
      {
        clientId: app.clientId,
        userId: user._id,
        familyId: tokenDoc.familyId,
        hasIdToken: Boolean(idToken),
      },
      '[OAuthTokenService] Token refreshed successfully',
    );

    // 15. Format standards-compliant response
    const responseDto: TokenResponseDto = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: expiresIn,
      scope: effectiveScopes.join(' '),
      refresh_token: refreshResult.rawRefreshToken,
    };

    if (idToken) {
      responseDto.id_token = idToken;
    }

    return responseDto;
  }
}

export const oauthTokenService = new OAuthTokenService();
