import { Request, Response } from 'express';
import crypto from 'crypto';
import { getConfig } from '../../../config';
import { OidcDiscoveryConfiguration } from '../types/signing.types';

export class DiscoveryController {
  private getIssuer(): string {
    const rawIssuer =
      process.env.ISSUER_URL || getConfig().AUTH_BASE_URL || 'https://auth.alethia.com';
    return rawIssuer.replace(/\/+$/, ''); // Strip trailing slashes
  }

  /**
   * ALE-BE-045: Serves OpenID Connect Discovery document (RFC 8414 / OIDC Discovery 1.0).
   * Describes the issuer, endpoints, supported scopes, algorithms, and grant types.
   */
  async getOpenIdConfiguration(req: Request, res: Response): Promise<void> {
    const issuer = this.getIssuer();

    const discovery: OidcDiscoveryConfiguration = {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      end_session_endpoint: `${issuer}/oidc/logout`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
      code_challenge_methods_supported: ['S256', 'plain'],
      claims_supported: [
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        'email',
        'email_verified',
        'name',
        'given_name',
        'family_name',
      ],
    };

    const bodyString = JSON.stringify(discovery);
    const etag = `W/"${crypto.createHash('sha256').update(bodyString).digest('hex').substring(0, 32)}"`;

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.setHeader('ETag', etag);

    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }

    res.status(200).send(bodyString);
  }
}

export const discoveryController = new DiscoveryController();

