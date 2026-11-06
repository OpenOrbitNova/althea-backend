import crypto from 'crypto';
import { SignJWT, jwtVerify } from 'jose';
import { getConfig } from '../../../config';
import { GenerateAccessTokenParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';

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

export class AccessTokenService {
  private getSigningKey(): Uint8Array {
    const secret = getConfig().ENCRYPTION_KEY || 'alethia-development-default-super-secret-key-32-chars';
    return new TextEncoder().encode(secret.padEnd(32, '!').slice(0, 32));
  }

  private getIssuer(): string {
    return process.env.ISSUER_URL || getConfig().AUTH_BASE_URL || 'https://auth.alethia.com';
  }

  /**
   * ALE-BE-040: Generates a cryptographically signed, short-lived JWT access token.
   * Default lifetime: 15 minutes (900 seconds).
   */
  async generateAccessToken(
    params: GenerateAccessTokenParams,
  ): Promise<{ accessToken: string; expiresIn: number }> {
    const now = Math.floor(Date.now() / 1000);
    const ttlSeconds = params.ttlSeconds || 900; // 15 minutes default
    const expiresAt = now + ttlSeconds;
    const jti = `tok_${crypto.randomBytes(16).toString('base64url')}`;

    const accessToken = await new SignJWT({
      tenant_id: params.organizationId.toString(),
      scope: params.scopes.join(' '),
      jti,
    })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuer(this.getIssuer())
      .setSubject(params.userId.toString())
      .setAudience(params.clientId)
      .setIssuedAt(now)
      .setExpirationTime(expiresAt)
      .sign(this.getSigningKey());

    return {
      accessToken,
      expiresIn: ttlSeconds,
    };
  }

  /**
   * Validates and verifies an access token JWT.
   */
  async verifyAccessToken(token: string): Promise<DecodedAccessToken> {
    try {
      const { payload } = await jwtVerify(token, this.getSigningKey(), {
        issuer: this.getIssuer(),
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
    } catch {
      throw new OAuthProtocolError('invalid_grant', 'Invalid or expired access token');
    }
  }
}

export const accessTokenService = new AccessTokenService();
