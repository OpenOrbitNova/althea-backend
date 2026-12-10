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

export const GITHUB_AUTH_ENDPOINT = 'https://github.com/login/oauth/authorize';
export const GITHUB_TOKEN_ENDPOINT = 'https://github.com/login/oauth/access_token';
export const GITHUB_USER_ENDPOINT = 'https://api.github.com/user';
export const GITHUB_USER_EMAILS_ENDPOINT = 'https://api.github.com/user/emails';
export const DEFAULT_GITHUB_SCOPES = ['read:user', 'user:email'];

export interface GitHubUserResponse {
  id: number | string;
  login: string;
  name?: string | null;
  email?: string | null;
  avatar_url?: string | null;
  bio?: string | null;
  company?: string | null;
  location?: string | null;
}

export interface GitHubEmailResponse {
  email: string;
  primary: boolean;
  verified: boolean;
  visibility?: string | null;
}

export interface GitHubTokenResponsePayload {
  access_token?: string;
  token_type?: string;
  scope?: string;
  error?: string;
  error_description?: string;
  error_uri?: string;
}

export class GitHubProvider implements IdentityProvider {
  readonly type: IdentityProviderType = 'GITHUB';

  /**
   * Generates the GitHub OAuth authorization URL.
   */
  async getAuthorizationUrl(context: ProviderAuthorizationContext): Promise<string> {
    if (!context.clientId) {
      throw new ProviderConfigurationError('GitHub clientId is required to generate authorization URL');
    }

    if (!context.redirectUri) {
      throw new ProviderConfigurationError('redirectUri is required to generate authorization URL');
    }

    if (!context.state) {
      throw new ProviderConfigurationError('state parameter is required for CSRF protection');
    }

    const scopes =
      context.scopes && context.scopes.length > 0 ? context.scopes : DEFAULT_GITHUB_SCOPES;

    const url = new URL(GITHUB_AUTH_ENDPOINT);
    url.searchParams.set('client_id', context.clientId);
    url.searchParams.set('redirect_uri', context.redirectUri);
    url.searchParams.set('scope', scopes.join(' '));
    url.searchParams.set('state', context.state);
    url.searchParams.set('allow_signup', 'true');

    if (context.additionalParams) {
      for (const [key, value] of Object.entries(context.additionalParams)) {
        url.searchParams.set(key, value);
      }
    }

    return url.toString();
  }

  /**
   * Exchanges authorization code server-side for GitHub tokens.
   */
  async exchangeCode(context: ProviderCodeExchangeContext): Promise<ProviderTokenResponse> {
    const logger = getLogger();

    if (!context.code) {
      throw new InvalidAuthorizationCodeError('Authorization code is required');
    }

    if (!context.clientId || !context.clientSecret) {
      throw new ProviderConfigurationError('GitHub client credentials are required for code exchange');
    }

    const bodyParams = new URLSearchParams({
      code: context.code,
      client_id: context.clientId,
      client_secret: context.clientSecret,
      redirect_uri: context.redirectUri,
    });

    if (context.additionalParams) {
      for (const [k, v] of Object.entries(context.additionalParams)) {
        bodyParams.set(k, v);
      }
    }

    let response: globalThis.Response;
    try {
      response = await fetch(GITHUB_TOKEN_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'User-Agent': 'Alethia-Auth',
        },
        body: bodyParams.toString(),
      });
    } catch (err: unknown) {
      logger.error({ err }, '[GitHubProvider] Network failure contacting GitHub token endpoint');
      throw new ProviderCommunicationError('Failed to communicate with GitHub token endpoint');
    }

    const data = (await response.json().catch(() => ({}))) as GitHubTokenResponsePayload;

    if (!response.ok || data.error) {
      const errorString = String(data?.error || '').toLowerCase();
      const errorDesc = data?.error_description || 'GitHub token exchange failed';

      logger.warn(
        { status: response.status, error: data?.error },
        '[GitHubProvider] GitHub token exchange rejected',
      );

      if (
        errorString === 'bad_verification_code' ||
        errorString === 'invalid_grant' ||
        errorDesc.toLowerCase().includes('verification code')
      ) {
        throw new InvalidAuthorizationCodeError(
          `GitHub rejected authorization code: ${errorDesc}`,
        );
      }

      if (
        response.status === 401 ||
        errorString === 'incorrect_client_credentials' ||
        errorString === 'invalid_client'
      ) {
        throw new ProviderAuthenticationError(
          `GitHub client authentication failed: ${errorDesc}`,
        );
      }

      throw new ProviderCommunicationError(`GitHub token endpoint error: ${errorDesc}`);
    }

    if (!data.access_token) {
      throw new ProviderCommunicationError('GitHub token response did not contain access_token');
    }

    return {
      accessToken: data.access_token,
      tokenType: data.token_type || 'Bearer',
      scope: data.scope,
      rawTokenResponse: {
        token_type: data.token_type,
        scope: data.scope,
      },
    };
  }

  /**
   * Retrieves user profile and resolves verified primary email from GitHub.
   */
  async getUserProfile(context: ProviderProfileContext): Promise<ExternalIdentityProfile> {
    const logger = getLogger();

    if (!context.accessToken) {
      throw new ProviderAuthenticationError('Access token is required to fetch GitHub user profile');
    }

    // 1. Fetch base GitHub user profile
    let rawUser: GitHubUserResponse | null = null;
    try {
      const userResponse = await fetch(GITHUB_USER_ENDPOINT, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${context.accessToken}`,
          Accept: 'application/vnd.github.v3+json',
          'User-Agent': 'Alethia-Auth',
        },
      });

      if (userResponse.ok) {
        rawUser = (await userResponse.json()) as GitHubUserResponse;
      } else {
        logger.warn(
          { status: userResponse.status },
          '[GitHubProvider] GitHub User API call returned non-200 status',
        );
      }
    } catch (err: unknown) {
      logger.error({ err }, '[GitHubProvider] Network failure contacting GitHub User API');
      throw new ProviderCommunicationError('Failed to communicate with GitHub user endpoint');
    }

    if (!rawUser || !rawUser.id) {
      throw new ProviderCommunicationError('Failed to retrieve valid user identity from GitHub');
    }

    // 2. Fetch user emails to resolve verified primary email
    let emailList: GitHubEmailResponse[] = [];
    try {
      const emailsResponse = await fetch(GITHUB_USER_EMAILS_ENDPOINT, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${context.accessToken}`,
          Accept: 'application/vnd.github.v3+json',
          'User-Agent': 'Alethia-Auth',
        },
      });

      if (emailsResponse.ok) {
        emailList = (await emailsResponse.json()) as GitHubEmailResponse[];
      } else {
        logger.warn(
          { status: emailsResponse.status },
          '[GitHubProvider] GitHub User Emails API call returned non-200 status',
        );
      }
    } catch (err: unknown) {
      logger.warn({ err }, '[GitHubProvider] Failed contacting GitHub User Emails endpoint');
    }

    // Email resolution priority:
    // 1. Primary AND Verified email from /user/emails
    // 2. Any Verified email from /user/emails
    // 3. User profile email attribute (if present)
    let resolvedEmail: string | undefined;
    let isEmailVerified = false;

    if (Array.isArray(emailList) && emailList.length > 0) {
      const primaryVerified = emailList.find((e) => e.primary && e.verified);
      if (primaryVerified) {
        resolvedEmail = primaryVerified.email;
        isEmailVerified = true;
      } else {
        const anyVerified = emailList.find((e) => e.verified);
        if (anyVerified) {
          resolvedEmail = anyVerified.email;
          isEmailVerified = true;
        } else {
          // Fallback to first primary email even if unverified
          const primaryUnverified = emailList.find((e) => e.primary);
          if (primaryUnverified) {
            resolvedEmail = primaryUnverified.email;
            isEmailVerified = Boolean(primaryUnverified.verified);
          }
        }
      }
    }

    if (!resolvedEmail && rawUser.email) {
      resolvedEmail = rawUser.email;
      isEmailVerified = false;
    }

    if (resolvedEmail) {
      resolvedEmail = resolvedEmail.trim().toLowerCase();
    }

    const displayName = rawUser.name || rawUser.login;

    return {
      provider: 'GITHUB',
      providerUserId: String(rawUser.id),
      email: resolvedEmail,
      emailVerified: isEmailVerified,
      displayName,
      username: rawUser.login,
      avatarUrl: rawUser.avatar_url || undefined,
      rawProfile: {
        ...rawUser,
        emails: emailList,
      },
    };
  }
}

export const githubProvider = new GitHubProvider();

