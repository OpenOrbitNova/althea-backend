/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  GoogleProvider,
  GOOGLE_AUTH_ENDPOINT,
  GOOGLE_TOKEN_ENDPOINT,
  GOOGLE_USERINFO_ENDPOINT,
} from '../../src/modules/providers/google/google.provider';
import {
  InvalidAuthorizationCodeError,
  ProviderAuthenticationError,
  ProviderCommunicationError,
  ProviderConfigurationError,
} from '../../src/modules/providers/errors';

describe('Epic 10: Google Provider (ALE-BE-032)', () => {
  let provider: GoogleProvider;

  beforeEach(() => {
    vi.restoreAllMocks();
    provider = new GoogleProvider();
  });

  describe('Authorization URL Generation', () => {
    it('should generate official Google authorization URL with all required OIDC/OAuth parameters', async () => {
      const urlString = await provider.getAuthorizationUrl({
        clientId: 'google-client-id-xyz',
        redirectUri: 'https://auth.alethia.dev/api/v1/auth/google/callback',
        state: 'secure_crypto_state_123',
        nonce: 'secure_crypto_nonce_456',
        scopes: ['openid', 'email', 'profile'],
      });

      expect(urlString.startsWith(GOOGLE_AUTH_ENDPOINT)).toBe(true);

      const parsed = new URL(urlString);
      expect(parsed.searchParams.get('client_id')).toBe('google-client-id-xyz');
      expect(parsed.searchParams.get('redirect_uri')).toBe('https://auth.alethia.dev/api/v1/auth/google/callback');
      expect(parsed.searchParams.get('response_type')).toBe('code');
      expect(parsed.searchParams.get('scope')).toBe('openid email profile');
      expect(parsed.searchParams.get('state')).toBe('secure_crypto_state_123');
      expect(parsed.searchParams.get('nonce')).toBe('secure_crypto_nonce_456');
      expect(parsed.searchParams.get('access_type')).toBe('offline');
      expect(parsed.searchParams.get('prompt')).toBe('select_account consent');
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
      const mockGoogleTokenResponse = {
        access_token: 'ya29.mock_google_access_token',
        token_type: 'Bearer',
        expires_in: 3599,
        refresh_token: 'mock_google_refresh_token',
        id_token: 'header.payload.signature',
        scope: 'openid https://www.googleapis.com/auth/userinfo.email',
      };

      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => mockGoogleTokenResponse,
      } as any);

      const tokens = await provider.exchangeCode({
        clientId: 'google-client-id',
        clientSecret: 'google-client-secret',
        redirectUri: 'https://auth.alethia.dev/callback',
        code: 'valid_google_code_123',
      });

      expect(fetchSpy).toHaveBeenCalledWith(
        GOOGLE_TOKEN_ENDPOINT,
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            'Content-Type': 'application/x-www-form-urlencoded',
          }),
        }),
      );

      // Verify request body contained credentials server-side
      const callBody = fetchSpy.mock.calls[0][1]?.body as string;
      const parsedBody = new URLSearchParams(callBody);
      expect(parsedBody.get('code')).toBe('valid_google_code_123');
      expect(parsedBody.get('client_id')).toBe('google-client-id');
      expect(parsedBody.get('client_secret')).toBe('google-client-secret');
      expect(parsedBody.get('grant_type')).toBe('authorization_code');

      expect(tokens.accessToken).toBe('ya29.mock_google_access_token');
      expect(tokens.expiresIn).toBe(3599);
      expect(tokens.idToken).toBe('header.payload.signature');
    });

    it('should map invalid_grant error to InvalidAuthorizationCodeError', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: false,
        status: 400,
        json: async () => ({
          error: 'invalid_grant',
          error_description: 'Code was already redeemed or expired',
        }),
      } as any);

      await expect(
        provider.exchangeCode({
          clientId: 'client_id',
          clientSecret: 'client_secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'expired_code',
        }),
      ).rejects.toThrow(InvalidAuthorizationCodeError);
    });

    it('should map invalid_client error to ProviderAuthenticationError', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'invalid_client',
          error_description: 'The OAuth client was not found',
        }),
      } as any);

      await expect(
        provider.exchangeCode({
          clientId: 'wrong_client_id',
          clientSecret: 'wrong_secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'valid_code',
        }),
      ).rejects.toThrow(ProviderAuthenticationError);
    });

    it('should map network failure to ProviderCommunicationError', async () => {
      vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Connection timed out'));

      await expect(
        provider.exchangeCode({
          clientId: 'client_id',
          clientSecret: 'client_secret',
          redirectUri: 'https://auth.alethia.dev/callback',
          code: 'valid_code',
        }),
      ).rejects.toThrow(ProviderCommunicationError);
    });
  });

  describe('User Profile Retrieval & Normalization', () => {
    it('should fetch from Google UserInfo endpoint and normalize into ExternalIdentityProfile', async () => {
      const mockUserInfo = {
        sub: '109876543210987654321',
        email: 'alice@example.com',
        email_verified: true,
        name: 'Alice Smith',
        given_name: 'Alice',
        family_name: 'Smith',
        picture: 'https://lh3.googleusercontent.com/alice.jpg',
      };

      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => mockUserInfo,
      } as any);

      const profile = await provider.getUserProfile({
        accessToken: 'mock_access_token',
      });

      expect(fetchSpy).toHaveBeenCalledWith(
        GOOGLE_USERINFO_ENDPOINT,
        expect.objectContaining({
          headers: expect.objectContaining({
            Authorization: 'Bearer mock_access_token',
          }),
        }),
      );

      expect(profile.provider).toBe('GOOGLE');
      expect(profile.providerUserId).toBe('109876543210987654321');
      expect(profile.email).toBe('alice@example.com');
      expect(profile.emailVerified).toBe(true);
      expect(profile.firstName).toBe('Alice');
      expect(profile.lastName).toBe('Smith');
      expect(profile.displayName).toBe('Alice Smith');
      expect(profile.avatarUrl).toBe('https://lh3.googleusercontent.com/alice.jpg');
      expect(profile.rawProfile).toEqual(mockUserInfo);
    });

    it('should fallback to ID token payload when UserInfo endpoint fails', async () => {
      // Create mock JWT id_token
      const idTokenPayload = {
        sub: 'id_token_sub_99999',
        email: 'bob@example.com',
        email_verified: true,
        name: 'Bob Jones',
        picture: 'https://lh3.googleusercontent.com/bob.jpg',
      };
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
      const payloadB64 = Buffer.from(JSON.stringify(idTokenPayload)).toString('base64url');
      const idToken = `${headerB64}.${payloadB64}.fake_signature`;

      // Simulate UserInfo endpoint failing
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({
        ok: false,
        status: 500,
      } as any);

      const profile = await provider.getUserProfile({
        accessToken: 'mock_access_token',
        idToken,
      });

      expect(profile.provider).toBe('GOOGLE');
      expect(profile.providerUserId).toBe('id_token_sub_99999');
      expect(profile.email).toBe('bob@example.com');
      expect(profile.displayName).toBe('Bob Jones');
    });
  });
});
