import { describe, it, expect } from 'vitest';
import {
  IdentityProvider,
  IdentityProviderType,
  ProviderAuthorizationContext,
  ProviderCodeExchangeContext,
  ProviderProfileContext,
  ProviderTokenResponse,
  ExternalIdentityProfile,
  ProviderError,
  ProviderConfigurationError,
  InvalidAuthorizationCodeError,
} from '../../src/modules/providers';

/**
 * Mock implementation of IdentityProvider to verify the interface contract (ALE-BE-029).
 */
class MockGoogleProvider implements IdentityProvider {
  readonly type: IdentityProviderType = 'GOOGLE';

  async getAuthorizationUrl(context: ProviderAuthorizationContext): Promise<string> {
    if (!context.clientId) {
      throw new ProviderConfigurationError('clientId is required to generate authorization URL');
    }
    const params = new URLSearchParams({
      client_id: context.clientId,
      redirect_uri: context.redirectUri,
      response_type: 'code',
      scope: (context.scopes || ['openid', 'email', 'profile']).join(' '),
      state: context.state,
    });
    return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
  }

  async exchangeCode(context: ProviderCodeExchangeContext): Promise<ProviderTokenResponse> {
    if (!context.code || context.code === 'invalid_code') {
      throw new InvalidAuthorizationCodeError('Invalid authorization code provided');
    }
    return {
      accessToken: 'mock_access_token_123',
      tokenType: 'Bearer',
      expiresIn: 3600,
      refreshToken: 'mock_refresh_token_456',
      idToken: 'mock_id_token_789',
      scope: 'openid email profile',
      rawTokenResponse: { access_token: 'mock_access_token_123', expires_in: 3600 },
    };
  }

  async getUserProfile(context: ProviderProfileContext): Promise<ExternalIdentityProfile> {
    if (!context.accessToken) {
      throw new ProviderError('accessToken is required to retrieve profile', 401, 'PROVIDER_AUTHENTICATION_ERROR');
    }
    // Simulate raw Google userinfo response normalization
    const rawGooglePayload = {
      sub: 'google_user_998877',
      email: 'john.doe@gmail.com',
      email_verified: true,
      given_name: 'John',
      family_name: 'Doe',
      name: 'John Doe',
      picture: 'https://lh3.googleusercontent.com/avatar.jpg',
    };

    return {
      provider: this.type,
      providerUserId: rawGooglePayload.sub,
      email: rawGooglePayload.email,
      emailVerified: rawGooglePayload.email_verified,
      firstName: rawGooglePayload.given_name,
      lastName: rawGooglePayload.family_name,
      displayName: rawGooglePayload.name,
      avatarUrl: rawGooglePayload.picture,
      rawProfile: rawGooglePayload,
    };
  }
}

/**
 * Mock implementation of GitHub provider demonstrating multi-provider support for a single user.
 */
class MockGitHubProvider implements IdentityProvider {
  readonly type: IdentityProviderType = 'GITHUB';

  async getAuthorizationUrl(context: ProviderAuthorizationContext): Promise<string> {
    const params = new URLSearchParams({
      client_id: context.clientId,
      redirect_uri: context.redirectUri,
      scope: (context.scopes || ['user:email', 'read:user']).join(' '),
      state: context.state,
    });
    return `https://github.com/login/oauth/authorize?${params.toString()}`;
  }

  async exchangeCode(_context: ProviderCodeExchangeContext): Promise<ProviderTokenResponse> {
    return {
      accessToken: 'gho_mock_github_token_999',
      tokenType: 'bearer',
      scope: 'read:user,user:email',
    };
  }

  async getUserProfile(_context: ProviderProfileContext): Promise<ExternalIdentityProfile> {
    // Notice: same user email (john.doe@gmail.com) can be linked from GitHub with a distinct providerUserId
    return {
      provider: this.type,
      providerUserId: 'github_445566',
      email: 'john.doe@gmail.com',
      emailVerified: true,
      displayName: 'johndoe-dev',
      avatarUrl: 'https://avatars.githubusercontent.com/u/445566',
    };
  }
}

describe('Epic 9: Identity Provider Interface (ALE-BE-029)', () => {
  it('should generate standardized authorization URL with all required query parameters', async () => {
    const provider = new MockGoogleProvider();
    const authUrl = await provider.getAuthorizationUrl({
      clientId: 'google_client_id_123',
      redirectUri: 'https://app.example.com/oauth/callback',
      state: 'secure_random_state_xyz',
      scopes: ['openid', 'email', 'profile'],
    });

    expect(authUrl).toContain('https://accounts.google.com/o/oauth2/v2/auth?');
    expect(authUrl).toContain('client_id=google_client_id_123');
    expect(authUrl).toContain('redirect_uri=https%3A%2F%2Fapp.example.com%2Foauth%2Fcallback');
    expect(authUrl).toContain('state=secure_random_state_xyz');
    expect(authUrl).toContain('scope=openid+email+profile');
  });

  it('should exchange code for standardized provider token response', async () => {
    const provider = new MockGoogleProvider();
    const tokenResponse = await provider.exchangeCode({
      clientId: 'google_client_id_123',
      clientSecret: 'google_secret_456',
      redirectUri: 'https://app.example.com/oauth/callback',
      code: 'valid_auth_code_789',
    });

    expect(tokenResponse.accessToken).toBe('mock_access_token_123');
    expect(tokenResponse.tokenType).toBe('Bearer');
    expect(tokenResponse.expiresIn).toBe(3600);
    expect(tokenResponse.idToken).toBe('mock_id_token_789');
  });

  it('should map invalid authorization code to InvalidAuthorizationCodeError', async () => {
    const provider = new MockGoogleProvider();
    await expect(
      provider.exchangeCode({
        clientId: 'google_client_id_123',
        clientSecret: 'google_secret_456',
        redirectUri: 'https://app.example.com/oauth/callback',
        code: 'invalid_code',
      }),
    ).rejects.toThrow(InvalidAuthorizationCodeError);
  });

  it('should retrieve and normalize user profile into ExternalIdentityProfile', async () => {
    const provider = new MockGoogleProvider();
    const profile = await provider.getUserProfile({
      accessToken: 'mock_access_token_123',
    });

    expect(profile.provider).toBe('GOOGLE');
    expect(profile.providerUserId).toBe('google_user_998877');
    expect(profile.email).toBe('john.doe@gmail.com');
    expect(profile.emailVerified).toBe(true);
    expect(profile.firstName).toBe('John');
    expect(profile.lastName).toBe('Doe');
    expect(profile.displayName).toBe('John Doe');
    expect(profile.avatarUrl).toBe('https://lh3.googleusercontent.com/avatar.jpg');
    expect(profile.rawProfile).toBeDefined();
  });

  it('should support multiple providers for the same user identity (Google & GitHub)', async () => {
    const googleProvider = new MockGoogleProvider();
    const githubProvider = new MockGitHubProvider();

    const googleProfile = await googleProvider.getUserProfile({ accessToken: 'google_token' });
    const githubProfile = await githubProvider.getUserProfile({ accessToken: 'github_token' });

    // Both profiles resolve to the same user email but have separate provider types & external user IDs
    expect(googleProfile.email).toBe(githubProfile.email);
    expect(googleProfile.provider).toBe('GOOGLE');
    expect(githubProfile.provider).toBe('GITHUB');
    expect(googleProfile.providerUserId).not.toBe(githubProfile.providerUserId);
  });
});
