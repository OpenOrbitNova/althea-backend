import crypto from 'crypto';
import { SignJWT, jwtVerify } from 'jose';
import { Types } from 'mongoose';
import { RefreshToken, RefreshTokenDocument } from '../models/refresh-token.model';
import { getConfig, getLogger } from '../../../config';
import { InvalidGrantError } from '../../../shared/errors';

export interface IssueAccessTokenParams {
  userId: string | Types.ObjectId;
  applicationId: string | Types.ObjectId;
  organizationId: string | Types.ObjectId;
  scopes: string[];
  ttlSeconds?: number;
}

export interface AccessTokenPayload {
  sub: string;
  aud: string;
  tenant_id: string;
  scope: string;
  iss: string;
  iat: number;
  exp: number;
}

export interface IssueRefreshTokenParams {
  userId: string | Types.ObjectId;
  applicationId: string | Types.ObjectId;
  organizationId: string | Types.ObjectId;
  sessionId: string;
  familyId?: string;
  ttlDays?: number;
  scopes?: string[];
}

export class TokenService {
  private getSecretKey(): Uint8Array {
    const secret = getConfig().ENCRYPTION_KEY || 'alethia-development-default-super-secret-key-32-chars';
    return new TextEncoder().encode(secret.padEnd(32, '!').slice(0, 32));
  }

  private getIssuer(): string {
    return process.env.ISSUER_URL || 'https://auth.alethia.com';
  }

  private hashToken(rawToken: string): string {
    return crypto.createHash('sha256').update(rawToken).digest('hex');
  }

  /**
   * WILD-017: Issues a cryptographically signed, tenant-and-application isolated access token.
   */
  async issueAccessToken(params: IssueAccessTokenParams): Promise<{ accessToken: string; expiresIn: number }> {
    const userIdStr = params.userId.toString();
    const appIdStr = params.applicationId.toString();
    const orgIdStr = params.organizationId.toString();
    const ttlSeconds = params.ttlSeconds || 3600; // 1 hour default
    const now = Math.floor(Date.now() / 1000);

    const accessToken = await new SignJWT({
      tenant_id: orgIdStr,
      scope: params.scopes.join(' '),
    })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setIssuer(this.getIssuer())
      .setSubject(userIdStr)
      .setAudience(appIdStr)
      .setIssuedAt(now)
      .setExpirationTime(now + ttlSeconds)
      .sign(this.getSecretKey());

    return {
      accessToken,
      expiresIn: ttlSeconds,
    };
  }

  /**
   * WILD-017: Validates access token and strictly verifies tenant and application boundaries.
   */
  async verifyAccessToken(
    token: string,
    expectedContext: { applicationId?: string | Types.ObjectId; organizationId?: string | Types.ObjectId } = {},
  ): Promise<AccessTokenPayload> {
    try {
      const { payload } = await jwtVerify(token, this.getSecretKey(), {
        issuer: this.getIssuer(),
      });

      const tokenPayload: AccessTokenPayload = {
        sub: payload.sub as string,
        aud: payload.aud as string,
        tenant_id: payload.tenant_id as string,
        scope: payload.scope as string,
        iss: payload.iss as string,
        iat: payload.iat as number,
        exp: payload.exp as number,
      };

      // Application isolation check (WILD-017)
      if (expectedContext.applicationId) {
        const expectedApp = expectedContext.applicationId.toString();
        if (tokenPayload.aud !== expectedApp) {
          throw new InvalidGrantError('Access token was not issued for this application');
        }
      }

      // Tenant isolation check (WILD-017)
      if (expectedContext.organizationId) {
        const expectedOrg = expectedContext.organizationId.toString();
        if (tokenPayload.tenant_id !== expectedOrg) {
          throw new InvalidGrantError('Access token was not issued for this tenant');
        }
      }

      return tokenPayload;
    } catch (err: unknown) {
      if (err instanceof InvalidGrantError) {
        throw err;
      }
      throw new InvalidGrantError('Invalid or expired access token');
    }
  }

  /**
   * WILD-018: Issues a secure refresh token strictly bound to user, tenant, and application.
   */
  async issueRefreshToken(
    params: IssueRefreshTokenParams,
  ): Promise<{ rawRefreshToken: string; tokenDoc: RefreshTokenDocument }> {
    const rawEntropy = crypto.randomBytes(32).toString('base64url');
    const rawRefreshToken = `rt_${rawEntropy}`;
    const tokenHash = this.hashToken(rawRefreshToken);
    const tokenId = `rkt_${crypto.randomBytes(16).toString('base64url')}`;
    const familyId = params.familyId || `fam_${crypto.randomBytes(16).toString('base64url')}`;
    const ttlDays = params.ttlDays || getConfig().REFRESH_TOKEN_TTL_DAYS || 30;
    const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);

    const tokenDoc = await RefreshToken.create({
      tokenId,
      sessionId: params.sessionId,
      userId: new Types.ObjectId(params.userId),
      applicationId: new Types.ObjectId(params.applicationId),
      organizationId: new Types.ObjectId(params.organizationId),
      tokenHash,
      status: 'ACTIVE',
      familyId,
      scopes: params.scopes || [],
      issuedAt: new Date(),
      expiresAt,
    });

    return {
      rawRefreshToken,
      tokenDoc,
    };
  }

  /**
   * WILD-018: Rotates refresh token ensuring tenant and application boundaries are strictly preserved.
   */
  async rotateRefreshToken(
    rawToken: string,
    expectedContext: { applicationId: string | Types.ObjectId; organizationId: string | Types.ObjectId },
  ): Promise<{ rawRefreshToken: string; tokenDoc: RefreshTokenDocument; userId: Types.ObjectId }> {
    const logger = getLogger();
    const tokenHash = this.hashToken(rawToken);

    const tokenDoc = await RefreshToken.findOne({ tokenHash });
    if (!tokenDoc) {
      throw new InvalidGrantError('Invalid refresh token');
    }

    // Replay attack detection (WILD-018): If already USED or REVOKED, invalidate the entire family
    if (tokenDoc.status !== 'ACTIVE') {
      logger.warn(
        { familyId: tokenDoc.familyId, status: tokenDoc.status },
        '[TokenService] Refresh token reuse detected! Revoking family.',
      );
      await RefreshToken.updateMany({ familyId: tokenDoc.familyId }, { status: 'REVOKED', revokedAt: new Date() });
      throw new InvalidGrantError('Refresh token reuse detected. Please re-authenticate.');
    }

    // Expiration check
    if (tokenDoc.expiresAt.getTime() < Date.now()) {
      tokenDoc.status = 'REVOKED';
      tokenDoc.revokedAt = new Date();
      await tokenDoc.save();
      throw new InvalidGrantError('Refresh token has expired');
    }

    // Application isolation check (WILD-018)
    const expectedAppId = expectedContext.applicationId.toString();
    if (tokenDoc.applicationId.toString() !== expectedAppId) {
      logger.warn(
        { expectedAppId, tokenAppId: tokenDoc.applicationId },
        '[TokenService] Cross-application refresh token exchange rejected',
      );
      throw new InvalidGrantError('Refresh token was not issued for this application');
    }

    // Tenant isolation check (WILD-018)
    const expectedOrgId = expectedContext.organizationId.toString();
    if (tokenDoc.organizationId && tokenDoc.organizationId.toString() !== expectedOrgId) {
      logger.warn(
        { expectedOrgId, tokenOrgId: tokenDoc.organizationId },
        '[TokenService] Cross-tenant refresh token exchange rejected',
      );
      throw new InvalidGrantError('Refresh token was not issued for this tenant');
    }

    // Mark current token as USED
    tokenDoc.status = 'USED';
    tokenDoc.lastUsedAt = new Date();

    // Issue new token in same family
    const nextResult = await this.issueRefreshToken({
      userId: tokenDoc.userId,
      applicationId: tokenDoc.applicationId,
      organizationId: tokenDoc.organizationId || new Types.ObjectId(expectedOrgId),
      sessionId: tokenDoc.sessionId,
      familyId: tokenDoc.familyId,
      scopes: tokenDoc.scopes,
    });

    tokenDoc.replacedByTokenId = nextResult.tokenDoc.tokenId;
    await tokenDoc.save();

    return {
      rawRefreshToken: nextResult.rawRefreshToken,
      tokenDoc: nextResult.tokenDoc,
      userId: tokenDoc.userId,
    };
  }
}

export const tokenService = new TokenService();
