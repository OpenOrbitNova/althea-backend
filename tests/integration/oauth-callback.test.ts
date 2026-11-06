/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application, ApplicationRedirectUri, ApplicationAccess } from '../../src/modules/applications/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { PasswordCredential } from '../../src/modules/identity/models/password-credential.model';
import { OAuthTransaction, AuthorizationCode } from '../../src/modules/oauth/models';
import { AuditLog } from '../../src/modules/audit/models';
import { ApplicationProviderConfiguration } from '../../src/modules/providers/models';

describe('Epic 13: OAuth Authorization Callback & Code Issuance (ALE-BE-038)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_123456789012345678901234';
  const registeredUri = 'https://client.example.com/oauth/callback';
  const clientState = 'client_state_secure_random_xyz';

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
    vi.spyOn(Application, 'findById').mockResolvedValue(mockApp() as any);
    vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue({ _id: orgId, ownerId: userId, status: 'ACTIVE' } as any);
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({ organizationId: orgId, userId, status: 'ACTIVE' } as any);
    vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({ applicationId: appId, userId, status: 'ACTIVE' } as any);
  });

  describe('Hosted Password Authentication & Authorization Code Delivery', () => {
    it('should generate authorization code, transition transaction to COMPLETED, and return safe callback URL with code & state', async () => {
      const mockTx = {
        transactionId: 'tx_auth_flow_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid', 'profile', 'email'],
        state: clientState,
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({ applicationId: appId, uri: registeredUri } as any);

      const mockUserDoc = {
        _id: userId,
        email: 'shopper@example.com',
        username: 'shopper',
        status: 'ACTIVE',
        createdAt: new Date(),
      };
      vi.spyOn(User, 'findOne').mockResolvedValue(mockUserDoc as any);

      const mockCredential = {
        userId,
        isLocked: vi.fn().mockReturnValue(false),
        verify: vi.fn().mockResolvedValue(true),
        resetFailedAttempts: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue(mockCredential as any);

      vi.spyOn(Session, 'create').mockResolvedValue({
        sessionId: 'ses_shopper_active',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      } as any);

      let savedAuthCode: any = null;
      vi.spyOn(AuthorizationCode, 'create').mockImplementation(async (doc: any) => {
        savedAuthCode = doc;
        return {
          ...doc,
          _id: new Types.ObjectId(),
          isExpired: () => false,
          isConsumed: () => false,
          save: vi.fn(),
        } as any;
      });

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_auth_flow_123/authenticate')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          email: 'shopper@example.com',
          password: 'ValidPassword123!',
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.code).toBeDefined();
      expect(response.body.data.code).toMatch(/^ac_[A-Za-z0-9_-]+/);
      expect(response.body.data.state).toBe(clientState);

      // Verify callback URL formatting
      const callbackUrl = new URL(response.body.data.redirectUri);
      expect(callbackUrl.origin + callbackUrl.pathname).toBe(registeredUri);
      expect(callbackUrl.searchParams.get('code')).toBe(response.body.data.code);
      expect(callbackUrl.searchParams.get('state')).toBe(clientState);
      expect(callbackUrl.hash).toBe(''); // No URI fragments

      // Verify transaction was completed
      expect(mockTx.authorizationStatus).toBe('COMPLETED');
      expect((mockTx as any).completedAt).toBeInstanceOf(Date);

      // Verify code was stored only as hash in database
      expect(savedAuthCode).toBeDefined();
      expect(savedAuthCode.rawCode).toBeUndefined();
      expect(savedAuthCode.codeHash).toBeDefined();
      expect(savedAuthCode.clientId).toBe(clientId);
      expect(savedAuthCode.redirectUri).toBe(registeredUri);
    });

    it('should reject authentication and code generation if transaction has expired', async () => {
      const expiredTx = {
        transactionId: 'tx_expired_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() - 5000), // Expired
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(expiredTx as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_expired_123/authenticate')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          email: 'shopper@example.com',
          password: 'ValidPassword123!',
        });

      expect(response.status).toBe(400);
      expect(response.body.error.message).toContain('expired');
      expect(expiredTx.authorizationStatus).toBe('EXPIRED');
    });
  });

  describe('SSO / Active Session Direct Authorization Code Issuance', () => {
    it('should immediately issue code and redirect to client callback when active session is detected', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: registeredUri,
      } as any);

      const mockUserDoc = {
        _id: userId,
        email: 'user@example.com',
        displayName: 'Test User',
        status: 'ACTIVE',
      };
      vi.spyOn(User, 'findById').mockResolvedValue(mockUserDoc as any);

      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_active_sso',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      } as any);

      const mockTx = {
        transactionId: 'tx_sso_auto_123',
        applicationId: appId,
        clientId,
        redirectUri: registeredUri,
        scopes: ['openid', 'profile'],
        state: clientState,
        userId,
        authenticationStatus: 'AUTHENTICATED',
        authorizationStatus: 'AUTHORIZED',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockTx as any);
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({
        _id: new Types.ObjectId(),
        isExpired: () => false,
        isConsumed: () => false,
      } as any);

      const response = await request(app)
        .get(
          `/oauth/authorize?client_id=${clientId}&redirect_uri=${registeredUri}&response_type=code&state=${clientState}`,
        )
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', 'ses_active_sso')
        .set('Accept', 'application/json');

      expect(response.status).toBe(200);
      expect(response.body.data.authenticated).toBe(true);
      expect(response.body.data.code).toBeDefined();
      expect(response.body.data.state).toBe(clientState);
      expect(response.body.data.redirectUri).toContain(registeredUri);
      expect(response.body.data.redirectUri).toContain(`code=${response.body.data.code}`);
      expect(response.body.data.redirectUri).toContain(`state=${clientState}`);
    });
  });

  describe('POST /api/v1/oauth/transactions/:transactionId/complete', () => {
    it('should allow completing authorized transaction and return code with callback URL', async () => {
      const mockTx = {
        transactionId: 'tx_ready_to_complete',
        applicationId: appId,
        clientId,
        userId,
        redirectUri: registeredUri,
        scopes: ['openid', 'profile'],
        state: clientState,
        authorizationStatus: 'AUTHORIZED',
        authenticationStatus: 'AUTHENTICATED',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: registeredUri,
      } as any);
      vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({
        _id: new Types.ObjectId(),
        isExpired: () => false,
        isConsumed: () => false,
      } as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_ready_to_complete/complete')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.code).toBeDefined();
      expect(response.body.data.state).toBe(clientState);
      expect(response.body.data.redirectUri).toContain('code=');
      expect(mockTx.authorizationStatus).toBe('COMPLETED');
    });

    it('REPLAY PROTECTION: should reject completing transaction if already COMPLETED', async () => {
      const completedTx = {
        transactionId: 'tx_already_done',
        applicationId: appId,
        clientId,
        userId,
        redirectUri: registeredUri,
        scopes: ['openid'],
        authorizationStatus: 'COMPLETED',
        completedAt: new Date(Date.now() - 10000),
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(completedTx as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_already_done/complete')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(409);
      expect(response.body.error.message).toContain('already been completed');
    });

    it('should reject completing transaction if CANCELLED', async () => {
      const cancelledTx = {
        transactionId: 'tx_user_cancelled',
        applicationId: appId,
        clientId,
        userId,
        redirectUri: registeredUri,
        scopes: ['openid'],
        authorizationStatus: 'CANCELLED',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(cancelledTx as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_user_cancelled/complete')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(403);
      expect(response.body.error.message).toContain('cancelled');
    });
  });
});

