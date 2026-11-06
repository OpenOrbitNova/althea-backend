import crypto from 'crypto';
import { getConfig } from '../../../config';
import { GenerateAccessTokenParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { signingService } from '../../signing/services/signing.service';

export interface DecodedAccessToken {
  iss: string;
  sub: string;
  aud: string;
  tenant_id: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
}

export interface DecodedApplicationToken {
  iss: string;
  sub: string;
  aud: string;
  client_id: string;
  token_type: 'application';
  scope: string;
  tenant_id?: string;
  iat: number;
  exp: number;
  jti: string;
}

export interface GenerateApplicationTokenParams {
  applicationId: string;
  organizationId: string;
  clientId: string;
  scopes?: string[];
  ttlSeconds?: number;
}

export class AccessTokenService {
  private getIssuer(): string {
    return (
      process.env.ISSUER_URL ||
      getConfig().AUTH_BASE_URL ||
      'https://auth.alethia.com'
    ).replace(/\/+$/, '');
  }

  /**
   * ALE-BE-040 & ALE-BE-043: Generates an asymmetrically signed (RS256) JWT access token with kid.
   * Default lifetime: 15 minutes (900 seconds).
   */
  async generateAccessToken(
    params: GenerateAccessTokenParams,
  ): Promise<{ accessToken: string; expiresIn: number }> {
    const ttlSeconds = params.ttlSeconds || 900; // 15 minutes default
    const jti = `tok_${crypto.randomBytes(16).toString('base64url')}`;

    const accessToken = await signingService.sign(
      {
        tenant_id: params.organizationId.toString(),
        scope: params.scopes.join(' '),
        jti,
      },
      {
        typ: 'at+jwt',
        issuer: this.getIssuer(),
        subject: params.userId.toString(),
        audience: params.clientId,
        expiresIn: ttlSeconds,
      },
    );

    return {
      accessToken,
      expiresIn: ttlSeconds,
    };
  }

  /**
   * Validates and verifies an access token JWT using asymmetric RS256 signature.
   */
  async verifyAccessToken(token: string): Promise<DecodedAccessToken> {
    try {
      const { payload } = await signingService.verify(token, {
        issuer: this.getIssuer(),
        allowedAlgorithms: ['RS256'],
      });

      return {
        iss: payload.iss as string,
        sub: payload.sub as string,
        aud: payload.aud as string,
        tenant_id: payload.tenant_id as string,
        scope: payload.scope as string,
        iat: payload.iat as number,
        exp: payload.exp as number,
        jti: payload.jti as string,
      };
    } catch (err) {
      if (err instanceof OAuthProtocolError) throw err;
      throw new OAuthProtocolError('invalid_grant', 'Invalid or expired access token');
    }
  }
  /**
   * ALE-BE-085: Generates a short-lived (<= 30 min) application access token.
   * Default lifetime: 15 minutes (900 seconds).
   * Represents backend application identity, not an end user.
   */
  async generateApplicationToken(
    params: GenerateApplicationTokenParams,
  ): Promise<{ accessToken: string; expiresIn: number }> {
    const rawTtl = params.ttlSeconds || 900;
    const ttlSeconds = Math.min(Math.max(rawTtl, 60), 1800); // 15 mins default, max 30 mins (1800s)
    const jti = `apptok_${crypto.randomBytes(16).toString('base64url')}`;
    const scopes = params.scopes?.length
      ? params.scopes
      : ['hosted_login:initiate', 'application:read'];

    const accessToken = await signingService.sign(
      {
        tenant_id: params.organizationId,
        client_id: params.clientId,
        token_type: 'application',
        scope: scopes.join(' '),
        jti,
      },
      {
        typ: 'at+jwt',
        issuer: this.getIssuer(),
        subject: params.applicationId,
        audience: 'alethia',
        expiresIn: ttlSeconds,
      },
    );

    return {
      accessToken,
      expiresIn: ttlSeconds,
    };
  }

  /**
   * ALE-BE-086: Validates and verifies an application access token.
   * Ensures token_type is strictly 'application' and audience is 'alethia'.
   */
  async verifyApplicationToken(token: string): Promise<DecodedApplicationToken> {
    try {
      const { payload } = await signingService.verify(token, {
        issuer: this.getIssuer(),
        allowedAlgorithms: ['RS256'],
      });

      if (payload.token_type !== 'application') {
        throw new OAuthProtocolError(
          'invalid_grant',
          'Token is not an application access token',
        );
      }

      if (payload.aud !== 'alethia') {
        throw new OAuthProtocolError(
          'invalid_grant',
          'Invalid token audience for application access',
        );
      }

      return {
        iss: payload.iss as string,
        sub: payload.sub as string,
        aud: payload.aud as string,
        client_id: payload.client_id as string,
        token_type: 'application',
        scope: (payload.scope as string) || '',
        tenant_id: payload.tenant_id as string | undefined,
        iat: payload.iat as number,
        exp: payload.exp as number,
        jti: payload.jti as string,
      };
    } catch (err) {
      if (err instanceof OAuthProtocolError) throw err;
      throw new OAuthProtocolError('invalid_grant', 'Invalid or expired application access token');
    }
  }
}

export const accessTokenService = new AccessTokenService();
