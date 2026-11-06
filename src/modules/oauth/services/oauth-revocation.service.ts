import crypto from 'crypto';
import { Application } from '../../applications/models';
import { RefreshToken } from '../../tokens/models/refresh-token.model';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { AuditLog } from '../../audit/models';
import { verifyPassword } from '../../../infrastructure/crypto';
import { getLogger } from '../../../config';
import { RequestContext } from '../../providers/types';

export interface RevokeTokenParams {
  token?: string;
  token_type_hint?: string;
  client_id?: string;
  client_secret?: string;
}

export class OAuthRevocationService {
  /**
   * ALE-BE-058: RFC 7009 OAuth 2.0 Token Revocation
   * Revokes refresh tokens and cascades revocation to the token family.
   * Responds with 200 OK for invalid or unknown tokens without leaking status.
   */
  async revokeToken(params: RevokeTokenParams, ctx: RequestContext = {}): Promise<{ success: boolean }> {
    const logger = getLogger();

    // 1. Client Authentication
    if (!params.client_id || typeof params.client_id !== 'string' || !params.client_id.trim()) {
      logger.warn('[OAuthRevocationService] Revocation request missing client_id');
      throw new OAuthProtocolError('invalid_client', 'Client authentication failed (missing client_id)', 401);
    }

    const clientId = params.client_id.trim();
    const app = await Application.findOne({ clientId });
    if (!app || app.status === 'DEACTIVATED') {
      logger.warn({ clientId }, '[OAuthRevocationService] Client not found or deactivated');
      throw new OAuthProtocolError('invalid_client', 'Client authentication failed', 401);
    }

    if (app.status !== 'ACTIVE') {
      logger.warn({ clientId, status: app.status }, '[OAuthRevocationService] Client not active');
      throw new OAuthProtocolError('unauthorized_client', `Application is ${app.status.toLowerCase()}`, 403);
    }

    // Confidential client authentication: verify secret if clientSecretHash exists
    if (app.clientSecretHash) {
      if (!params.client_secret) {
        logger.warn({ clientId }, '[OAuthRevocationService] Confidential client missing secret');
        throw new OAuthProtocolError('invalid_client', 'Client authentication failed (missing secret)', 401);
      }
      const isMatch = await verifyPassword(params.client_secret, app.clientSecretHash);
      if (!isMatch) {
        logger.warn({ clientId }, '[OAuthRevocationService] Invalid client credentials');
        throw new OAuthProtocolError('invalid_client', 'Client authentication failed', 401);
      }
    }

    // 2. Validate token parameter (RFC 7009 Section 2.1)
    if (!params.token || typeof params.token !== 'string' || !params.token.trim()) {
      throw new OAuthProtocolError('invalid_request', 'token parameter is required', 400);
    }

    const rawToken = params.token.trim();
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

    // 3. Lookup refresh token
    const tokenDoc = await RefreshToken.findOne({ tokenHash });
    if (!tokenDoc) {
      // RFC 7009 Section 2.2: If token is invalid or does not exist, return 200 OK without leaking existence
      logger.info({ clientId }, '[OAuthRevocationService] Token not found in RefreshToken; returning 200 per RFC 7009');
      return { success: true };
    }

    // 4. Client ownership check (RFC 7009 Section 2.2)
    if (tokenDoc.applicationId.toString() !== app._id.toString()) {
      logger.warn(
        { clientId, tokenAppId: tokenDoc.applicationId, appDocId: app._id },
        '[OAuthRevocationService] Client attempted to revoke token belonging to another application',
      );
      throw new OAuthProtocolError('unauthorized_client', 'Token was not issued to this client', 403);
    }

    // 5. Invalidate refresh token and cascade to entire family
    if (tokenDoc.status !== 'REVOKED') {
      tokenDoc.status = 'REVOKED';
      tokenDoc.revokedAt = new Date();
      tokenDoc.revokedReason = 'CLIENT_REVOCATION';
      if (typeof tokenDoc.save === 'function') {
        await tokenDoc.save();
      }
    }

    await RefreshToken.updateMany(
      { familyId: tokenDoc.familyId },
      { status: 'REVOKED', revokedAt: new Date() },
    );

    // 6. Record audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'TOKEN_REVOKED',
      userId: tokenDoc.userId,
      applicationId: app._id,
      organizationId: tokenDoc.organizationId || app.organizationId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        tokenId: tokenDoc.tokenId,
        familyId: tokenDoc.familyId,
        tokenType: params.token_type_hint || 'refresh_token',
        revokedBy: 'RFC_7009_REVOCATION',
      },
    });

    logger.info(
      { clientId, tokenId: tokenDoc.tokenId, familyId: tokenDoc.familyId },
      '[OAuthRevocationService] Token successfully revoked',
    );

    return { success: true };
  }
}

export const oauthRevocationService = new OAuthRevocationService();

