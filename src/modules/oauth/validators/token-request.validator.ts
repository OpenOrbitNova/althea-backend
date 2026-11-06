import { TokenRequestParams } from '../types/token.types';
import { OAuthProtocolError } from '../errors/oauth-protocol.error';

export class TokenRequestValidator {
  static validate(params: TokenRequestParams): {
    grantType: 'authorization_code';
    code: string;
    redirectUri: string;
    clientId: string;
    codeVerifier?: string;
  } {
    // 1. Validate grant_type (RFC 6749 Section 4.1.3 & 5.2)
    if (!params.grant_type || typeof params.grant_type !== 'string') {
      throw new OAuthProtocolError('invalid_request', 'grant_type parameter is required');
    }

    const grantType = params.grant_type.trim();
    if (grantType !== 'authorization_code') {
      throw new OAuthProtocolError(
        'unsupported_grant_type',
        `Unsupported grant_type '${grantType}'. Only 'authorization_code' is supported.`,
      );
    }

    // 2. Validate code
    if (!params.code || typeof params.code !== 'string' || !params.code.trim()) {
      throw new OAuthProtocolError('invalid_request', 'code parameter is required');
    }

    // 3. Validate redirect_uri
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

    // 4. Validate client_id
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
}

