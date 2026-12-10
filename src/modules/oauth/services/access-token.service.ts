import crypto from 'crypto';
import { SignJWT, jwtVerify, decodeProtectedHeader, decodeJwt } from 'jose';
import { getConfig } from '../../../config';
import { GenerateAccessTokenParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';
import { signingService } from '../../signing/services/signing.service';
import { Application } from '../../applications/models';
import { decrypt } from '../../../infrastructure/crypto/encryption';

export interface DecodedAccessToken {
  iss: string;
  sub: string;
  aud: string;
  client_id?: string;
  tenant_id: string;
  scope: string;
  email?: string;
  name?: string;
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
   * Generates a JWT access token.
   * If clientSecret is provided, symmetrically signs using HS256 keyed to the application client secret,
   * enabling the client application to directly decrypt/verify the token locally without calling remote services.
   * Otherwise falls back to Alethia's asymmetric RS256 signature.
   * Default lifetime: 15 minutes (900 seconds).
   */
  async generateAccessToken(
    params: GenerateAccessTokenParams,
  ): Promise<{ accessToken: string; expiresIn: number }> {
    const ttlSeconds = params.ttlSeconds || 900; // 15 minutes default
    const jti = `tok_${crypto.randomBytes(16).toString('base64url')}`;
    const now = Math.floor(Date.now() / 1000);

    const displayName =
      params.user?.displayName ||
      params.user?.username ||
      params.user?.email?.split('@')[0];

    const payloadClaims: Record<string, unknown> = {
      tenant_id: params.organizationId.toString(),
      client_id: params.clientId,
      scope: params.scopes.join(' '),
      jti,
    };

    if (params.user?.email) {
      payloadClaims.email = params.user.email;
    }
    if (displayName) {
      payloadClaims.name = displayName;
    }

    let accessToken: string;

    if (params.clientSecret) {
      // Symmetrically sign with clientSecret (HS256) for local client verification
      const secretKey = new TextEncoder().encode(params.clientSecret);
      accessToken = await new SignJWT(payloadClaims)
        .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
        .setIssuedAt(now)
        .setIssuer(this.getIssuer())
        .setSubject(params.userId.toString())
        .setAudience(params.clientId)
        .setExpirationTime(now + ttlSeconds)
        .sign(secretKey);
    } else {
      accessToken = await signingService.sign(
        payloadClaims,
        {
          typ: 'at+jwt',
          issuer: this.getIssuer(),
          subject: params.userId.toString(),
          audience: params.clientId,
          expiresIn: ttlSeconds,
        },
      );
    }

    return {
      accessToken,
      expiresIn: ttlSeconds,
    };
  }

  /**
   * Validates and verifies an access token JWT.
   * Automatically inspects the algorithm header (HS256 vs RS256) and verifies accordingly.
   */
  async verifyAccessToken(token: string, clientSecret?: string): Promise<DecodedAccessToken> {
    try {
      const header = decodeProtectedHeader(token);

      if (header.alg === 'HS256') {
        let secret = clientSecret;
        if (!secret) {
          // Resolve clientSecret from application model if not explicitly passed
          const unverified = decodeJwt(token);
          const clientId = (unverified.aud as string) || (unverified.client_id as string);
          if (clientId) {
            const app = await Application.findOne({ clientId });
            if (app?.encryptedClientSecret) {
              secret = decrypt(app.encryptedClientSecret);
            }
          }
        }

        if (!secret) {
          throw new OAuthProtocolError('invalid_grant', 'Client secret required to verify HS256 token');
        }

        const secretKey = new TextEncoder().encode(secret);
        const { payload } = await jwtVerify(token, secretKey, {
          issuer: this.getIssuer(),
        });

        return {
          iss: payload.iss as string,
          sub: payload.sub as string,
          aud: payload.aud as string,
          client_id: (payload.client_id as string) || (payload.aud as string),
          tenant_id: payload.tenant_id as string,
          scope: payload.scope as string,
          email: payload.email as string | undefined,
          name: payload.name as string | undefined,
          iat: payload.iat as number,
          exp: payload.exp as number,
          jti: payload.jti as string,
        };
      }

      // RS256 verification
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
        email: payload.email as string | undefined,
        name: payload.name as string | undefined,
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
