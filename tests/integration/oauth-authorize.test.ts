/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import {
  Application,
  ApplicationRedirectUri,
  ApplicationAccess,
  ApplicationUser,
} from '../../src/modules/applications/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { PasswordCredential } from '../../src/modules/identity/models/password-credential.model';
import { OAuthTransaction, OAuthConsent, AuthorizationCode } from '../../src/modules/oauth/models';
import { hashPassword } from '../../src/infrastructure/crypto';
import { AuditLog } from '../../src/modules/audit/models';
import { ApplicationProviderConfiguration } from '../../src/modules/providers/models';

describe('Epic 12: OAuth Authorization Endpoint & Hosted Flow (ALE-BE-036)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_123456789012345678901234';
  const registeredUri = 'https://client.example.com/oauth/callback';

  const mockApp = (status = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Storefront',
    slug: 'acme-storefront',
    clientId,
    status,
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(null as any);
    vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue({ _id: orgId, ownerId: userId, status: 'ACTIVE' } as any);
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({ organizationId: orgId, userId, status: 'ACTIVE' } as any);
    vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({ applicationId: appId, userId, status: 'ACTIVE' } as any);
  });

  describe('GET /oauth/authorize - Request Validation', () => {
    it('should reject request when client_id is missing', async () => {
      const response = await request(app)
        .get('/oauth/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
      expect(response.body.error.message).toContain('client_id is required');
    });

    it('should reject unknown client_id with 404', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/oauth/authorize?client_id=non_existent_client&redirect_uri=https://example.com/cb&response_type=code')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(404);
      expect(response.body.error.message).toContain('client_id not found');
    });

    it('should reject inactive/deactivated applications with 403 Forbidden', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp('SUSPENDED') as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(403);
      expect(response.body.error.message).toContain('suspended');
    });

    it('should reject when redirect_uri is missing', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&response_type=code`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('redirect_uri is required');
    });

    it('should reject redirect_uri containing URI fragments (#) per RFC 6749', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent('https://client.example.com/cb#fragment')}&response_type=code`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('must not contain a fragment');
    });

    it('CRITICAL SECURITY: should reject unregistered redirect_uri and NEVER redirect to it', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null); // Not registered!

      const attackerUri = 'https://attacker.evil.com/phishing/callback';
      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${attackerUri}&response_type=code`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('redirect_uri is not registered');
      // Must not redirect to attacker
      expect(response.headers['location']).toBeUndefined();
    });

    it('should reject unsupported response_type', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=token`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain("Only 'code' is supported");
    });

    it('should reject unsupported scopes', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code&scope=openid evil_admin_grant`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('unsupported scope');
    });

    it('should reject weak/unsupported PKCE code_challenge_method', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code&code_challenge=xyz1234567890123456789012345678901234567890123&code_challenge_method=md5_weak`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('code_challenge_method');
    });
  });

  describe('GET /oauth/authorize - Session Detection & Redirection', () => {
    it('should create transaction and return hosted login destination when no active session exists', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const mockTx = {
        transactionId: 'tx_auth_12345',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        state: 'client_state_abc',
        authenticationStatus: 'PENDING',
        authorizationStatus: 'PENDING',
      };
      vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockTx as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code&state=client_state_abc`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Accept', 'application/json');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.transactionId).toBe('tx_auth_12345');
      expect(response.body.data.hostedAuthUrl).toContain('/oauth/authorize?transaction_id=tx_auth_12345');
      expect(response.body.data.authenticated).toBe(false);
    });

    it('should detect existing active session and authorize transaction without prompt', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const mockUserDoc = {
        _id: userId,
        email: 'user@example.com',
        displayName: 'Test User',
        status: 'ACTIVE',
      };
      vi.spyOn(User, 'findById').mockResolvedValue(mockUserDoc as any);

      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_active_123',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      } as any);

      const mockTx = {
        transactionId: 'tx_auth_sso_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid', 'profile'],
        state: 'client_state_sso',
        userId,
        authenticationStatus: 'AUTHENTICATED',
        authorizationStatus: 'AUTHORIZED',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockTx as any);
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code&state=client_state_sso`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_123')
        .set('Accept', 'application/json');

      expect(response.status).toBe(200);
      // SSO is intentionally removed: even with x-session-id, hosted UI auth is required
      expect(response.body.data.authenticated).toBe(false);
      expect(response.body.data.hostedAuthUrl).toContain('transaction_id=');
    });
  });

  describe('Hosted Authorization Flow Endpoints', () => {
    it('GET /api/v1/oauth/transactions/:transactionId should return safe metadata for UI', async () => {
      const mockTx = {
        transactionId: 'tx_details_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid', 'profile'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp() as any);

      const response = await request(app)
        .get('/api/v1/oauth/transactions/tx_details_123')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.data.transactionId).toBe('tx_details_123');
      expect(response.body.data.application.name).toBe('Acme Storefront');
      expect(response.body.data.scopes).toEqual(['openid', 'profile']);
      // Sensitive secrets must never be exposed
      expect(response.body.data.clientSecret).toBeUndefined();
      expect(response.body.data.codeChallenge).toBeUndefined();
    });

    it('POST /api/v1/oauth/transactions/:transactionId/authenticate should authenticate password and authorize transaction', async () => {
      const mockTx = {
        transactionId: 'tx_auth_pw_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp() as any);

      const passwordHash = await hashPassword('CorrectPassword123!');
      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue({
        _id: userId,
        applicationId: appId,
        organizationId: orgId,
        email: 'shopper@example.com',
        passwordHash,
        authMethods: ['PASSWORD'],
        profile: { displayName: 'shopper' },
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      } as any);

      vi.spyOn(OAuthConsent, 'findOne').mockResolvedValue({
        userId,
        applicationId: appId,
        scopes: ['openid', 'profile', 'email'],
      } as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_auth_pw_123/authenticate')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          email: 'shopper@example.com',
          password: 'CorrectPassword123!',
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.session.sessionId).toBe(`ses_app_${userId.toString()}`);
      expect(response.body.data.redirectUri).toContain(registeredUri);

      // Verify transaction was authorized/completed
      expect(['AUTHORIZED', 'COMPLETED']).toContain(mockTx.authorizationStatus);
      expect(mockTx.save).toHaveBeenCalled();
    });

    it('POST /api/v1/oauth/transactions/:transactionId/cancel should cancel authorization', async () => {
      const mockTx = {
        transactionId: 'tx_cancel_123',
        redirectUri: registeredUri,
        state: 'cancel_state_123',
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_cancel_123/cancel')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(mockTx.authorizationStatus).toBe('CANCELLED');
    });
  });
});
