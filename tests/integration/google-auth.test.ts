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
  googleProvider,
  identityResolutionService,
} from '../../src/modules/providers';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 10: Google Authentication Flow (ALE-BE-032 & ALE-BE-033)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');

  const mockApp = (authMethods: ('PASSWORD' | 'GOOGLE' | 'GITHUB')[] = ['PASSWORD', 'GOOGLE']) => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Web Portal',
    slug: 'acme-web-portal',
    clientId: 'alethia_app_123456789012345678901234',
    status: 'ACTIVE',
    authMethods,
  });

  const mockGoogleConfig = {
    _id: new Types.ObjectId(),
    applicationId: appId,
    provider: 'GOOGLE',
    clientId: 'google-client-id-123.apps.googleusercontent.com',
    encryptedClientSecret: encrypt('super-secret-google-secret'),
    scopes: ['openid', 'email', 'profile'],
    enabled: true,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  afterEach(() => {
    delete process.env.GOOGLE_CLIENT_ID;
    delete process.env.GOOGLE_CLIENT_SECRET;
  });

  describe('GET /api/v1/auth/google/authorize', () => {
    it('should reject request when applicationId is missing', async () => {
      const response = await request(app)
        .get('/api/v1/auth/google/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('applicationId is required');
    });

    it('should reject when Google authentication is not enabled for application', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD']) as any);

      const response = await request(app)
        .get(`/api/v1/auth/google/authorize?applicationId=${appId.toString()}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(403);
      expect(response.body.error.message).toContain('Google authentication is not enabled');
    });

    it('should reject when client redirect_uri is not registered for application', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD', 'GOOGLE']) as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGoogleConfig as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/auth/google/authorize?applicationId=${appId.toString()}&redirectUri=https://malicious-site.com/callback`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('redirect_uri is not registered');
    });

    it('should create auth transaction and return authorization URL with cryptographic state', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD', 'GOOGLE']) as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGoogleConfig as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: 'https://app.example.com/oauth/callback',
      } as any);

      const txCreateSpy = vi.spyOn(AuthTransaction, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .get(`/api/v1/auth/google/authorize?applicationId=${appId.toString()}&redirectUri=https://app.example.com/oauth/callback`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.authorizationUrl).toContain('https://accounts.google.com/o/oauth2/v2/auth?');
      expect(response.body.data.authorizationUrl).toContain('client_id=google-client-id-123.apps.googleusercontent.com');
      expect(response.body.data.state).toBeDefined();

      expect(txCreateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          provider: 'GOOGLE',
          applicationId: appId,
          redirectUri: 'https://app.example.com/oauth/callback',
          consumed: false,
        }),
      );
    });
  });

  describe('GET /api/v1/auth/google/callback', () => {
    const validState = 'valid_oauth_state_12345';
    const validCode = 'valid_google_auth_code_999';

    it('should reject callback when state parameter is missing', async () => {
      const response = await request(app)
        .get(`/api/v1/auth/google/callback?code=${validCode}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('state parameter is missing');
    });

    it('should reject callback when state is not found in database', async () => {
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/api/v1/auth/google/callback?code=${validCode}&state=invalid_state`)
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
        provider: 'GOOGLE',
        applicationId: appId,
      };
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(consumedTx as any);

      const response = await request(app)
        .get(`/api/v1/auth/google/callback?code=${validCode}&state=${validState}`)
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
        expiresAt: new Date(Date.now() - 1000), // Expired 1 second ago
        provider: 'GOOGLE',
        applicationId: appId,
      };
      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(expiredTx as any);

      const response = await request(app)
        .get(`/api/v1/auth/google/callback?code=${validCode}&state=${validState}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('expired');
    });

    it('should complete Google authentication, establish Alethia session, set cookie, and audit login', async () => {
      const mockTx = {
        state: validState,
        consumed: false,
        expiresAt: new Date(Date.now() + 600000),
        provider: 'GOOGLE',
        applicationId: appId,
        redirectUri: 'https://app.example.com/oauth/callback',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(AuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp(['PASSWORD', 'GOOGLE']) as any);
      vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(mockGoogleConfig as any);

      // Mock Google code exchange & profile retrieval
      vi.spyOn(googleProvider, 'exchangeCode').mockResolvedValue({
        accessToken: 'ya29.google_access_token_abc',
        tokenType: 'Bearer',
        expiresIn: 3600,
        idToken: 'mock_id_token',
      });

      vi.spyOn(googleProvider, 'getUserProfile').mockResolvedValue({
        provider: 'GOOGLE',
        providerUserId: 'google_user_sub_888',
        email: 'carol@example.com',
        emailVerified: true,
        displayName: 'Carol Danvers',
      });

      // Mock identity resolution
      const mockResolvedUser = {
        _id: userId,
        email: 'carol@example.com',
        displayName: 'Carol Danvers',
        status: 'ACTIVE',
      };

      vi.spyOn(identityResolutionService, 'resolveExternalIdentity').mockResolvedValue({
        user: mockResolvedUser as any,
        externalIdentity: {} as any,
        isNewUser: false,
        isNewLink: false,
      });

      // Mock Session creation
      const mockSessionDoc = {
        sessionId: 'ses_1234567890abcdef1234567890abcdef',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      };
      vi.spyOn(Session, 'create').mockResolvedValue(mockSessionDoc as any);
      const auditSpy = vi.spyOn(AuditLog, 'create');

      const response = await request(app)
        .get(`/api/v1/auth/google/callback?code=${validCode}&state=${validState}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.session.sessionId).toBe('ses_1234567890abcdef1234567890abcdef');
      expect(response.body.data.user.email).toBe('carol@example.com');
      expect(response.body.data.redirectUri).toBe('https://app.example.com/oauth/callback');

      // State is marked consumed
      expect(mockTx.consumed).toBe(true);

      // Session cookie is set
      const cookies = response.headers['set-cookie'];
      expect(cookies).toBeDefined();
      expect(cookies.some((c: string) => c.includes('alethia_session='))).toBe(true);

      // Audit log emitted
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'OAUTH_LOGIN',
          userId,
          applicationId: appId,
        }),
      );
    });
  });
});
