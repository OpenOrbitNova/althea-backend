import { TokenRequestParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';

export type ValidatedTokenRequest =
  | {
      grantType: 'authorization_code';
      code: string;
      redirectUri: string;
      clientId: string;
      codeVerifier?: string;
    }
  | {
      grantType: 'refresh_token';
      refreshToken: string;
      clientId: string;
      clientSecret?: string;
      scope?: string;
    }
  | {
      grantType: 'client_credentials';
      clientId: string;
      clientSecret: string;
      scope?: string;
    };

export class TokenRequestValidator {
  static validate(params: TokenRequestParams): ValidatedTokenRequest {
    // 1. Validate grant_type (RFC 6749 Section 4.1.3, Section 6 & Section 5.2)
    if (!params.grant_type || typeof params.grant_type !== 'string') {
      throw new OAuthProtocolError('invalid_request', 'grant_type parameter is required');
    }

    const grantType = params.grant_type.trim();

    // 2. Handle refresh_token grant (RFC 6749 Section 6)
    if (grantType === 'refresh_token') {
      if (!params.refresh_token || typeof params.refresh_token !== 'string' || !params.refresh_token.trim()) {
        throw new OAuthProtocolError('invalid_request', 'refresh_token parameter is required');
      }

      if (!params.client_id || typeof params.client_id !== 'string' || !params.client_id.trim()) {
        throw new OAuthProtocolError('invalid_client', 'client_id parameter is required');
      }

      return {
        grantType: 'refresh_token',
        refreshToken: params.refresh_token.trim(),
        clientId: params.client_id.trim(),
        clientSecret: params.client_secret ? params.client_secret.trim() : undefined,
        scope: params.scope ? params.scope.trim() : undefined,
      };
    }

    // 3. Handle client_credentials grant (RFC 6749 Section 4.4 & ALE-BE-085)
    if (grantType === 'client_credentials') {
      if (!params.client_id || typeof params.client_id !== 'string' || !params.client_id.trim()) {
        throw new OAuthProtocolError('invalid_client', 'client_id parameter is required');
      }

      if (!params.client_secret || typeof params.client_secret !== 'string' || !params.client_secret.trim()) {
        throw new OAuthProtocolError('invalid_client', 'client_secret parameter is required');
      }

      return {
        grantType: 'client_credentials',
        clientId: params.client_id.trim(),
        clientSecret: params.client_secret.trim(),
        scope: params.scope ? params.scope.trim() : undefined,
      };
    }

    // 4. Handle authorization_code grant (RFC 6749 Section 4.1.3)
    if (grantType === 'authorization_code') {
      // Validate code
      if (!params.code || typeof params.code !== 'string' || !params.code.trim()) {
        throw new OAuthProtocolError('invalid_request', 'code parameter is required');
      }

      // Validate redirect_uri
      if (!params.redirect_uri || typeof params.redirect_uri !== 'string' || !params.redirect_uri.trim()) {
        throw new OAuthProtocolError('invalid_request', 'redirect_uri parameter is required');
      }

      const redirectUri = params.redirect_uri.trim();
      if (redirectUri.includes('#')) {
        throw new OAuthProtocolError('invalid_request', 'redirect_uri must not contain a fragment component');
      }

      try {
        new URL(redirectUri);
      } catch {
        throw new OAuthProtocolError('invalid_request', 'redirect_uri must be a valid absolute URI');
      }

      // Validate client_id
      if (!params.client_id || typeof params.client_id !== 'string' || !params.client_id.trim()) {
        throw new OAuthProtocolError('invalid_client', 'client_id parameter is required');
      }

      return {
        grantType: 'authorization_code',
        code: params.code.trim(),
        redirectUri,
        clientId: params.client_id.trim(),
        codeVerifier: params.code_verifier ? params.code_verifier.trim() : undefined,
      };
    }

    throw new OAuthProtocolError(
      'unsupported_grant_type',
      `Unsupported grant_type '${grantType}'. Supported grant types are 'authorization_code', 'refresh_token', and 'client_credentials'.`,
    );
  }
}
