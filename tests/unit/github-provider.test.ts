/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  GitHubProvider,
  GITHUB_AUTH_ENDPOINT,
  GITHUB_TOKEN_ENDPOINT,
  GITHUB_USER_ENDPOINT,
  GITHUB_USER_EMAILS_ENDPOINT,
} from '../../src/modules/providers/github/github.provider';
import {
  InvalidAuthorizationCodeError,
  ProviderAuthenticationError,
  ProviderCommunicationError,
  ProviderConfigurationError,
} from '../../src/modules/providers/errors';

describe('Epic 11: GitHub Provider (ALE-BE-034)', () => {
  let provider: GitHubProvider;

  beforeEach(() => {
    vi.restoreAllMocks();
    provider = new GitHubProvider();
  });

  describe('Authorization URL Generation', () => {
    it('should generate official GitHub authorization URL with required parameters', async () => {
      const urlString = await provider.getAuthorizationUrl({
        clientId: 'github-client-id-xyz',
        redirectUri: 'https://auth.alethia.dev/api/v1/auth/github/callback',
        state: 'secure_crypto_state_123',
        scopes: ['read:user', 'user:email'],
      });

      expect(urlString.startsWith(GITHUB_AUTH_ENDPOINT)).toBe(true);

      const parsed = new URL(urlString);
      expect(parsed.searchParams.get('client_id')).toBe('github-client-id-xyz');
      expect(parsed.searchParams.get('redirect_uri')).toBe('https://auth.alethia.dev/api/v1/auth/github/callback');
      expect(parsed.searchParams.get('scope')).toBe('read:user user:email');
      expect(parsed.searchParams.get('state')).toBe('secure_crypto_state_123');
      expect(parsed.searchParams.get('allow_signup')).toBe('true');
      expect(urlString).not.toContain('client_secret');
    });

    it('should throw ProviderConfigurationError when required parameters are missing', async () => {
      await expect(
        provider.getAuthorizationUrl({
          clientId: '',
          redirectUri: 'https://auth.alethia.dev/callback',
          state: 'state_123',
        }),
      ).rejects.toThrow(ProviderConfigurationError);

      await expect(
        provider.getAuthorizationUrl({
          clientId: 'client_123',
          redirectUri: '',
          state: 'state_123',
        }),
      ).rejects.toThrow(ProviderConfigurationError);

      await expect(
        provider.getAuthorizationUrl({
          clientId: 'client_123',
          redirectUri: 'https://auth.alethia.dev/callback',
          state: '',
        }),
      ).rejects.toThrow(ProviderConfigurationError);
    });
  });

  describe('Authorization Code Exchange', () => {
    it('should exchange code server-side and parse provider token response', async () => {
      const mockGitHubTokenResponse = {
        access_token: 'gho_mock_github_access_token_123',
        token_type: 'Bearer',
        scope: 'read:user,user:email',
      };

      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => mockGitHubTokenResponse,
      } as any);

      const tokens = await provider.exchangeCode({
        clientId: 'github-client-id',
        clientSecret: 'github-client-secret',
        redirectUri: 'https://auth.alethia.dev/callback',
        code: 'valid_github_code_123',
      });

      expect(fetchSpy).toHaveBeenCalledWith(
        GITHUB_TOKEN_ENDPOINT,
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            Accept: 'application/json',
            'User-Agent': 'Alethia-Auth',
          }),
        }),
      );

      expect(tokens.accessToken).toBe('gho_mock_github_access_token_123');
      expect(tokens.tokenType).toBe('Bearer');
      expect(tokens.scope).toBe('read:user,user:email');
    });

    it('should map bad_verification_code to InvalidAuthorizationCodeError', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          error: 'bad_verification_code',
          error_description: 'The code passed is incorrect or expired.',
        }),
      } as any);

      await expect(
        provider.exchangeCode({
          clientId: 'github-client-id',
          clientSecret: 'github-client-secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'expired_code',
        }),
      ).rejects.toThrow(InvalidAuthorizationCodeError);
    });

    it('should map incorrect_client_credentials to ProviderAuthenticationError', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'incorrect_client_credentials',
          error_description: 'The client_id and/or client_secret passed are incorrect.',
        }),
      } as any);

      await expect(
        provider.exchangeCode({
          clientId: 'bad-client-id',
          clientSecret: 'bad-client-secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'any_code',
        }),
      ).rejects.toThrow(ProviderAuthenticationError);
    });

    it('should throw ProviderCommunicationError on network failure', async () => {
      vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Network reset'));

      await expect(
        provider.exchangeCode({
          clientId: 'id',
          clientSecret: 'secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'any_code',
        }),
      ).rejects.toThrow(ProviderCommunicationError);
    });
  });

  describe('User Profile & Email Resolution', () => {
    it('should retrieve profile and prioritize primary verified email from /user/emails', async () => {
      const mockUser = {
        id: 12345678,
        login: 'octocat',
        name: 'The Octocat',
        email: 'public@example.com',
        avatar_url: 'https://avatars.githubusercontent.com/u/12345678',
      };

      const mockEmails = [
        { email: 'unverified@example.com', primary: false, verified: false },
        { email: 'secondary-verified@example.com', primary: false, verified: true },
        { email: 'primary-verified@example.com', primary: true, verified: true },
      ];

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url: any) => {
        if (String(url).includes(GITHUB_USER_EMAILS_ENDPOINT)) {
          return { ok: true, status: 200, json: async () => mockEmails } as any;
        }
        if (String(url).includes(GITHUB_USER_ENDPOINT)) {
          return { ok: true, status: 200, json: async () => mockUser } as any;
        }
        return { ok: false, status: 404 } as any;
      });

      const profile = await provider.getUserProfile({
        accessToken: 'gho_mock_token',
      });

      expect(profile.provider).toBe('GITHUB');
      expect(profile.providerUserId).toBe('12345678');
      expect(profile.email).toBe('primary-verified@example.com');
      expect(profile.emailVerified).toBe(true);
      expect(profile.displayName).toBe('The Octocat');
      expect(profile.username).toBe('octocat');
      expect(profile.avatarUrl).toBe('https://avatars.githubusercontent.com/u/12345678');
    });

    it('should fallback to secondary verified email if no primary verified email exists', async () => {
      const mockUser = {
        id: 99999,
        login: 'devuser',
        name: null,
        email: null,
      };

      const mockEmails = [
        { email: 'primary-unverified@example.com', primary: true, verified: false },
        { email: 'verified-backup@example.com', primary: false, verified: true },
      ];

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (url: any) => {
        if (String(url).includes(GITHUB_USER_EMAILS_ENDPOINT)) {
          return { ok: true, status: 200, json: async () => mockEmails } as any;
        }
        return { ok: true, status: 200, json: async () => mockUser } as any;
      });

      const profile = await provider.getUserProfile({
        accessToken: 'gho_mock_token',
      });

      expect(profile.email).toBe('verified-backup@example.com');
      expect(profile.emailVerified).toBe(true);
      expect(profile.displayName).toBe('devuser'); // Name fallback to login
    });

    it('should throw ProviderCommunicationError when GitHub user API returns invalid or missing ID', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({}), // missing id
      } as any);

      await expect(
        provider.getUserProfile({
          accessToken: 'gho_mock_token',
        }),
      ).rejects.toThrow(ProviderCommunicationError);
    });
  });
});

