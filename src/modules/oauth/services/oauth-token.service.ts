import crypto from 'crypto';
import { Application } from '../../applications/models';
import { Organization } from '../../organizations/models';
import { User } from '../../identity/models';
import { OAuthTransaction } from '../models/oauth-transaction.model';
import { authorizationCodeService } from './authorization-code.service';
import { accessTokenService } from './access-token.service';
import { idTokenService } from './id-token.service';
import { tokenService } from '../../tokens/services/token.service';
import { TokenRequestValidator } from '../validators/token-request.validator';
import { TokenRequestParams, TokenResponseDto } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { AuditLog } from '../../audit/models';
import { getLogger } from '../../../config';
import { RequestContext } from '../../providers/types';

export class OAuthTokenService {
  /**
   * ALE-BE-039 & ALE-BE-042: Exchange authorization code for access, ID, and refresh tokens.
   */
  async exchangeToken(
    params: TokenRequestParams,
    ctx: RequestContext = {},
  ): Promise<TokenResponseDto> {
    const logger = getLogger();

    // 1. Validate request parameters
    const validated = TokenRequestValidator.validate(params);

    // 2. Validate client application
    const app = await Application.findOne({ clientId: validated.clientId });
    if (!app || app.status === 'DEACTIVATED') {
      logger.warn({ clientId: validated.clientId }, '[OAuthTokenService] Client not found or deactivated');
      throw new OAuthProtocolError('invalid_client', 'Client application not found');
    }

    if (app.status !== 'ACTIVE') {
      logger.warn({ clientId: validated.clientId, status: app.status }, '[OAuthTokenService] Application inactive');
      throw new OAuthProtocolError('unauthorized_client', `Application is ${app.status.toLowerCase()}`);
    }

    // 3. Validate tenant organization
    const org = await Organization.findById(app.organizationId);
    if (!org || org.status !== 'ACTIVE') {
      logger.warn({ organizationId: app.organizationId }, '[OAuthTokenService] Organization inactive');
      throw new OAuthProtocolError('unauthorized_client', 'Application belongs to an inactive organization');
    }

    // 4. Validate and atomically consume authorization code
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

    // 5. Validate associated user status
    const user = await User.findById(codeDoc.userId);
    if (!user || user.status !== 'ACTIVE') {
      logger.warn({ userId: codeDoc.userId, status: user?.status }, '[OAuthTokenService] User inactive or disabled');
      throw new OAuthProtocolError('invalid_grant', 'Associated user account is disabled or suspended');
    }

    // 6. Retrieve authorization transaction to extract nonce if present
    let nonce: string | undefined;
    if (codeDoc.transactionId) {
      const tx = await OAuthTransaction.findOne({ transactionId: codeDoc.transactionId });
      if (tx?.nonce) {
        nonce = tx.nonce;
      }
    }

    // 7. Generate Access Token (ALE-BE-040)
    const { accessToken, expiresIn } = await accessTokenService.generateAccessToken({
      userId: user._id,
      clientId: app.clientId,
      applicationId: app._id,
      organizationId: app.organizationId,
      scopes: codeDoc.scopes,
    });

    // 8. Generate ID Token if scopes include 'openid' (ALE-BE-041)
    let idToken: string | undefined;
    if (codeDoc.scopes.includes('openid')) {
      idToken = await idTokenService.generateIdToken({
        user,
        clientId: app.clientId,
        scopes: codeDoc.scopes,
        nonce,
        authTime: codeDoc.createdAt,
      });
    }

    // 9. Generate Refresh Token if scopes include 'offline_access'
    let rawRefreshToken: string | undefined;
    if (codeDoc.scopes.includes('offline_access')) {
      const refreshResult = await tokenService.issueRefreshToken({
        userId: user._id,
        applicationId: app._id,
        organizationId: app.organizationId,
        sessionId: codeDoc.sessionId,
      });
      rawRefreshToken = refreshResult.rawRefreshToken;
    }

    // 10. Audit log (NEVER log raw tokens or codes)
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

    // 11. Format standards-compliant token response (ALE-BE-042)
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
}

export const oauthTokenService = new OAuthTokenService();
