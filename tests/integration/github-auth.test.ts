/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Session } from '../../src/modules/sessions/models';
import { Application, ApplicationRedirectUri } from '../../src/modules/applications/models';
import { AuditLog } from '../../src/modules/audit/models';
import {
  AuthTransaction,
  ApplicationProviderConfiguration,
  githubProvider,
  identityResolutionService,
} from '../../src/modules/providers';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 11: GitHub Authentication Flow (ALE-BE-034)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');

  const mockApp = (authMethods: ('PASSWORD' | 'GOOGLE' | 'GITHUB')[] = ['PASSWORD', 'GITHUB']) => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Portal',
    slug: 'acme-web-portal',
    clientId: 'alethia_app_123456789012345678901234',
    status: 'ACTIVE',
    authMethods,
  });

  const mockGithubConfig = {
    _id: new Types.ObjectId(),
    applicationId: appId,
    provider: 'GITHUB',
    clientId: 'github-client-id-123',
    encryptedClientSecret: encrypt('super-secret-github-secret'),
    scopes: ['read:user', 'user:email'],
    enabled: true,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  afterEach(() => {
    delete process.env.GITHUB_CLIENT_ID;
    delete process.env.GITHUB_CLIENT_SECRET;
  });

  describe('GET /api/v1/auth/github/authorize', () => {
    it('should reject request when applicationId is missing', async () => {
      const response = await request(app)
        .get('/api/v1/auth/github/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('applicationId is required');
    });

    it('should reject when GitHub authentication is not enabled for application', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD']) as any);

      const response = await request(app)
        .get(`/api/v1/auth/github/authorize?applicationId=${appId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(403);
      expect(response.body.error.message).toContain('GitHub authentication is not enabled');
    });

    it('should reject when client redirect_uri is not registered for application', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD', 'GITHUB']) as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGithubConfig as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/auth/github/authorize?applicationId=${appId.toString()}&redirectUri=https://malicious-site.com/callback`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('redirect_uri is not registered');
    });

    it('should create auth transaction and return authorization URL with cryptographic state', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD', 'GITHUB']) as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGithubConfig as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: 'https://app.example.com/oauth/callback',
      } as any);

      const txCreateSpy = vi.spyOn(AuthTransaction, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .get(`/api/v1/auth/github/authorize?applicationId=${appId.toString()}&redirectUri=https://app.example.com/oauth/callback`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.authorizationUrl).toContain('https://github.com/login/oauth/authorize?');
      expect(response.body.data.authorizationUrl).toContain('client_id=github-client-id-123');
      expect(response.body.data.state).toBeDefined();

      expect(txCreateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          provider: 'GITHUB',
          applicationId: appId,
          redirectUri: 'https://app.example.com/oauth/callback',
          consumed: false,
        }),
      );
    });
  });

  describe('GET /api/v1/auth/github/callback', () => {
    const validState = 'valid_github_oauth_state_12345';
    const validCode = 'valid_github_auth_code_999';

    it('should reject callback when state parameter is missing', async () => {
      const response = await request(app)
        .get(`/api/v1/auth/github/callback?code=${validCode}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('state parameter is missing');
    });

    it('should reject callback when state is not found in database', async () => {
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/auth/github/callback?code=${validCode}&state=invalid_state`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('Invalid authentication state');
    });

    it('should reject callback if state has already been consumed (replay attack prevention)', async () => {
      const consumedTx = {
        state: validState,
        consumed: true,
        expiresAt: new Date(Date.now() + 600000),
        provider: 'GITHUB',
        applicationId: appId,
      };
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(consumedTx as any);

      const response = await request(app)
        .get(`/api/v1/auth/github/callback?code=${validCode}&state=${validState}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('already been consumed');
    });

    it('should reject callback if state has expired', async () => {
      const expiredTx = {
        state: validState,
        consumed: false,
        expiresAt: new Date(Date.now() - 1000),
        provider: 'GITHUB',
        applicationId: appId,
      };
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(expiredTx as any);

      const response = await request(app)
        .get(`/api/v1/auth/github/callback?code=${validCode}&state=${validState}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('expired');
    });

    it('should reject callback if GitHub returns error (e.g. user denied consent)', async () => {
      const response = await request(app)
        .get(`/api/v1/auth/github/callback?error=access_denied&error_description=User%20denied%20access`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.message).toContain('User denied access');
    });

    it('should complete GitHub authentication, establish Alethia session, set cookie, and audit login', async () => {
      const mockTx = {
        state: validState,
        consumed: false,
        expiresAt: new Date(Date.now() + 600000),
        provider: 'GITHUB',
        applicationId: appId,
        redirectUri: 'https://app.example.com/oauth/callback',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGithubConfig as any);

      vi.spyOn(githubProvider, 'exchangeCode').mockResolvedValue({
        accessToken: 'gho_mock_access_token_abc',
        tokenType: 'Bearer',
        scope: 'read:user,user:email',
      });

      vi.spyOn(githubProvider, 'getUserProfile').mockResolvedValue({
        provider: 'GITHUB',
        providerUserId: '987654321',
        email: 'developer@example.com',
        emailVerified: true,
        displayName: 'Dev Example',
        username: 'devexample',
        avatarUrl: 'https://avatars.githubusercontent.com/u/987654321',
        rawProfile: { id: 987654321, login: 'devexample' },
      });

      const mockResolvedUser = {
        _id: userId,
        email: 'developer@example.com',
        displayName: 'Dev Example',
        avatarUrl: 'https://avatars.githubusercontent.com/u/987654321',
      };

      vi.spyOn(identityResolutionService, 'resolveExternalIdentity').mockResolvedValue({
        user: mockResolvedUser as any,
        externalIdentity: {} as any,
        isNewUser: true,
        isNewLink: false,
      });

      vi.spyOn(Session, 'create').mockResolvedValue({
        sessionId: 'ses_github_session_12345',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 7 * 86400000),
      } as any);

      const response = await request(app)
        .get(`/api/v1/auth/github/callback?code=${validCode}&state=${validState}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.session.sessionId).toBe('ses_github_session_12345');
      expect(response.body.data.user.id).toBe(userId.toString());
      expect(response.body.data.user.email).toBe('developer@example.com');
      expect(response.body.data.redirectUri).toBe('https://app.example.com/oauth/callback');

      // Verify cookie
      const cookies = response.headers['set-cookie'];
      expect(cookies).toBeDefined();
      expect(cookies[0]).toContain('alethia_session=ses_github_session_12345');

      // Verify state was consumed
      expect(mockTx.consumed).toBe(true);
      expect(mockTx.save).toHaveBeenCalled();
    });
  });
});

