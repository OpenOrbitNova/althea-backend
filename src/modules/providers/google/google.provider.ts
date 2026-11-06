import { IdentityProvider } from '../interfaces/identity-provider.interface';
import {
  IdentityProviderType,
  ProviderAuthorizationContext,
  ProviderCodeExchangeContext,
  ProviderProfileContext,
  ProviderTokenResponse,
} from '../types/provider.types';
import { ExternalIdentityProfile } from '../types/external-identity.types';
import {
  InvalidAuthorizationCodeError,
  ProviderAuthenticationError,
  ProviderCommunicationError,
  ProviderConfigurationError,
} from '../errors/provider.errors';
import { getLogger } from '../../../config';

export const GOOGLE_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
export const GOOGLE_USERINFO_ENDPOINT = 'https://openidconnect.googleapis.com/v1/userinfo';
export const DEFAULT_GOOGLE_SCOPES = ['openid', 'email', 'profile'];

export interface GoogleUserInfoResponse {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  locale?: string;
}

export interface GoogleTokenResponsePayload {
  access_token?: string;
  token_type?: string;
  expires_in?: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
  error?: string;
  error_description?: string;
}

export class GoogleProvider implements IdentityProvider {
  readonly type: IdentityProviderType = 'GOOGLE';

  /**
   * Generates the Google OAuth 2.0 authorization URL.
   */
  async getAuthorizationUrl(context: ProviderAuthorizationContext): Promise<string> {
    if (!context.clientId) {
      throw new ProviderConfigurationError('Google clientId is required to generate authorization URL');
    }

    if (!context.redirectUri) {
      throw new ProviderConfigurationError('redirectUri is required to generate authorization URL');
    }

    if (!context.state) {
      throw new ProviderConfigurationError('state parameter is required for CSRF protection');
    }

    const scopes =
      context.scopes && context.scopes.length > 0 ? context.scopes : DEFAULT_GOOGLE_SCOPES;

    const url = new URL(GOOGLE_AUTH_ENDPOINT);
    url.searchParams.set('client_id', context.clientId);
    url.searchParams.set('redirect_uri', context.redirectUri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', scopes.join(' '));
    url.searchParams.set('state', context.state);
    url.searchParams.set('access_type', 'offline');
    url.searchParams.set('prompt', 'select_account consent');

    if (context.nonce) {
      url.searchParams.set('nonce', context.nonce);
    }

    if (context.additionalParams) {
      for (const [key, value] of Object.entries(context.additionalParams)) {
        url.searchParams.set(key, value);
      }
    }

    return url.toString();
  }

  /**
   * Exchanges authorization code server-side for Google tokens.
   */
  async exchangeCode(context: ProviderCodeExchangeContext): Promise<ProviderTokenResponse> {
    const logger = getLogger();

    if (!context.code) {
      throw new InvalidAuthorizationCodeError('Authorization code is required');
    }

    if (!context.clientId || !context.clientSecret) {
      throw new ProviderConfigurationError('Google client credentials are required for code exchange');
    }

    const bodyParams = new URLSearchParams({
      code: context.code,
      client_id: context.clientId,
      client_secret: context.clientSecret,
      redirect_uri: context.redirectUri,
      grant_type: 'authorization_code',
    });

    if (context.codeVerifier) {
      bodyParams.set('code_verifier', context.codeVerifier);
    }

    if (context.additionalParams) {
      for (const [k, v] of Object.entries(context.additionalParams)) {
        bodyParams.set(k, v);
      }
    }

    let response: globalThis.Response;
    try {
      response = await fetch(GOOGLE_TOKEN_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: bodyParams.toString(),
      });
    } catch (err: unknown) {
      logger.error({ err }, '[GoogleProvider] Network failure contacting Google token endpoint');
      throw new ProviderCommunicationError('Failed to communicate with Google token endpoint');
    }

    const data = (await response.json().catch(() => ({}))) as GoogleTokenResponsePayload;

    if (!response.ok) {
      const errorString = String(data?.error || '').toLowerCase();
      const errorDesc = data?.error_description || 'Token exchange failed';

      logger.warn(
        { status: response.status, error: data?.error },
        '[GoogleProvider] Google token exchange rejected',
      );

      if (errorString === 'invalid_grant') {
        throw new InvalidAuthorizationCodeError(
          `Google rejected authorization code: ${errorDesc}`,
        );
      }

      if (response.status === 401 || errorString === 'invalid_client') {
        throw new ProviderAuthenticationError(
          `Google client authentication failed: ${errorDesc}`,
        );
      }

      throw new ProviderCommunicationError(`Google token endpoint error: ${errorDesc}`);
    }

    if (!data.access_token) {
      throw new ProviderCommunicationError('Google token response did not contain access_token');
    }

    return {
      accessToken: data.access_token,
      tokenType: data.token_type || 'Bearer',
      expiresIn: data.expires_in,
      refreshToken: data.refresh_token,
      idToken: data.id_token,
      scope: data.scope,
      rawTokenResponse: {
        token_type: data.token_type,
        expires_in: data.expires_in,
        scope: data.scope,
      },
    };
  }

  /**
   * Retrieves and normalizes the user profile from Google.
   */
  async getUserProfile(context: ProviderProfileContext): Promise<ExternalIdentityProfile> {
    const logger = getLogger();

    if (!context.accessToken && !context.idToken) {
      throw new ProviderAuthenticationError('Access token or ID token is required to fetch user profile');
    }

    let rawUserInfo: GoogleUserInfoResponse | null = null;

    if (context.accessToken) {
      try {
        const response = await fetch(GOOGLE_USERINFO_ENDPOINT, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${context.accessToken}`,
            Accept: 'application/json',
          },
        });

        if (response.ok) {
          rawUserInfo = (await response.json()) as GoogleUserInfoResponse;
        } else {
          logger.warn(
            { status: response.status },
            '[GoogleProvider] Google UserInfo endpoint call failed',
          );
        }
      } catch (err: unknown) {
        logger.warn({ err }, '[GoogleProvider] Failed contacting Google UserInfo endpoint');
      }
    }

    // Fallback to ID token payload if userinfo endpoint was inaccessible but idToken is present
    if (!rawUserInfo && context.idToken) {
      try {
        const parts = context.idToken.split('.');
        if (parts.length >= 2) {
          const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf8');
          rawUserInfo = JSON.parse(payloadJson) as GoogleUserInfoResponse;
        }
      } catch (err: unknown) {
        logger.error({ err }, '[GoogleProvider] Failed parsing Google ID token payload');
      }
    }

    if (!rawUserInfo || !rawUserInfo.sub) {
      throw new ProviderCommunicationError('Failed to retrieve valid user identity from Google');
    }

    const displayName =
      rawUserInfo.name ||
      [rawUserInfo.given_name, rawUserInfo.family_name].filter(Boolean).join(' ') ||
      rawUserInfo.email ||
      rawUserInfo.sub;

    return {
      provider: 'GOOGLE',
      providerUserId: rawUserInfo.sub,
      email: rawUserInfo.email,
      emailVerified: Boolean(rawUserInfo.email_verified),
      firstName: rawUserInfo.given_name,
      lastName: rawUserInfo.family_name,
      displayName,
      avatarUrl: rawUserInfo.picture,
      rawProfile: rawUserInfo,
    };
  }
}

export const googleProvider = new GoogleProvider();
