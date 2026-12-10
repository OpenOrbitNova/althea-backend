import { SignJWT, jwtVerify, decodeProtectedHeader } from 'jose';
import { getConfig } from '../../../config';
import { GenerateIdTokenParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { signingService } from '../../signing/services/signing.service';

export interface DecodedIdToken {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  auth_time?: number;
  nonce?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
}

export class IdTokenService {
  private getIssuer(): string {
    return (
      process.env.ISSUER_URL ||
      getConfig().AUTH_BASE_URL ||
      'https://auth.alethia.com'
    ).replace(/\/+$/, '');
  }

  /**
   * ALE-BE-041 & ALE-BE-043: Generates an asymmetrically signed (RS256) OIDC ID token with kid.
   * Only called when requested scopes include 'openid'.
   */
  async generateIdToken(params: GenerateIdTokenParams): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const ttlSeconds = params.ttlSeconds || 900; // 15 minutes default

    const authTime =
      params.authTime instanceof Date
        ? Math.floor(params.authTime.getTime() / 1000)
        : typeof params.authTime === 'number'
          ? params.authTime
          : now;

    // Base OIDC required claims
    const claims: Record<string, unknown> = {
      auth_time: authTime,
    };

    // Nonce preservation from authorization transaction (OIDC Core Section 3.1.3.6)
    if (params.nonce) {
      claims.nonce = params.nonce;
    }

    // Scope-dependent claim: email
    if (params.scopes.includes('email') && params.user.email) {
      claims.email = params.user.email;
      claims.email_verified = Boolean(params.user.emailVerified);
    }

    // Scope-dependent claim: profile
    if (params.scopes.includes('profile')) {
      const displayName =
        params.user.displayName ||
        [params.user.firstName, params.user.lastName].filter(Boolean).join(' ') ||
        params.user.email;

      if (displayName) claims.name = displayName;
      if (params.user.firstName) claims.given_name = params.user.firstName;
      if (params.user.lastName) claims.family_name = params.user.lastName;
      if (params.user.avatarUrl) claims.picture = params.user.avatarUrl;
    }

    if (params.clientSecret) {
      const secretKey = new TextEncoder().encode(params.clientSecret);
      return await new SignJWT(claims)
        .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
        .setIssuedAt(now)
        .setIssuer(this.getIssuer())
        .setSubject(params.user._id.toString())
        .setAudience(params.clientId)
        .setExpirationTime(now + ttlSeconds)
        .sign(secretKey);
    }

    return await signingService.sign(claims, {
      typ: 'JWT',
      issuer: this.getIssuer(),
      subject: params.user._id.toString(),
      audience: params.clientId,
      expiresIn: ttlSeconds,
    });
  }

  /**
   * Validates and verifies an ID token JWT using HS256 (if clientSecret) or RS256 JWKS.
   */
  async verifyIdToken(
    token: string,
    expectedClientId?: string,
    options?: { clockTolerance?: number; clientSecret?: string },
  ): Promise<DecodedIdToken> {
    try {
      const header = decodeProtectedHeader(token);

      if (header.alg === 'HS256' && options?.clientSecret) {
        const secretKey = new TextEncoder().encode(options.clientSecret);
        const { payload } = await jwtVerify(token, secretKey, {
          issuer: this.getIssuer(),
          audience: expectedClientId,
          clockTolerance: options?.clockTolerance,
        });

        return {
          iss: payload.iss as string,
          sub: payload.sub as string,
          aud: payload.aud as string,
          iat: payload.iat as number,
          exp: payload.exp as number,
          auth_time: payload.auth_time as number | undefined,
          nonce: payload.nonce as string | undefined,
          email: payload.email as string | undefined,
          email_verified: payload.email_verified as boolean | undefined,
          name: payload.name as string | undefined,
          given_name: payload.given_name as string | undefined,
          family_name: payload.family_name as string | undefined,
          picture: payload.picture as string | undefined,
        };
      }

      const { payload } = await signingService.verify(token, {
        issuer: this.getIssuer(),
        audience: expectedClientId,
        allowedAlgorithms: ['RS256'],
        clockTolerance: options?.clockTolerance,
      });

      return {
        iss: payload.iss as string,
        sub: payload.sub as string,
        aud: payload.aud as string,
        iat: payload.iat as number,
        exp: payload.exp as number,
        auth_time: payload.auth_time as number | undefined,
        nonce: payload.nonce as string | undefined,
        email: payload.email as string | undefined,
        email_verified: payload.email_verified as boolean | undefined,
        name: payload.name as string | undefined,
        given_name: payload.given_name as string | undefined,
        family_name: payload.family_name as string | undefined,
        picture: payload.picture as string | undefined,
      };
    } catch (err) {
      if (err instanceof OAuthProtocolError) throw err;
      throw new OAuthProtocolError('invalid_grant', 'Invalid or expired ID token');
    }
  }
}

export const idTokenService = new IdTokenService();
