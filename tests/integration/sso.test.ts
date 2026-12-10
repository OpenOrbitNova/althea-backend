/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application, ApplicationRedirectUri, ApplicationAccess } from '../../src/modules/applications/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { Session } from '../../src/modules/sessions/models';
import { OAuthTransaction, AuthorizationCode } from '../../src/modules/oauth/models';
import { AuditLog } from '../../src/modules/audit/models';
import { ApplicationProviderConfiguration } from '../../src/modules/providers/models';

describe('Epic 19: Single Sign-On (SSO) (ALE-BE-055 & ALE-BE-056)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgAId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const orgBId = new Types.ObjectId('672b1234567890abcdefbbbb');
  const appA1Id = new Types.ObjectId('672b1234567890abcdef1111');
  const appA2Id = new Types.ObjectId('672b1234567890abcdef2222');
  const appB1Id = new Types.ObjectId('672b1234567890abcdef3333');

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const otherUserId = new Types.ObjectId('672b1234567890abcdef5678');

  const clientIdA1 = 'alethia_app_a1_123456789012345';
  const clientIdA2 = 'alethia_app_a2_123456789012345';
  const clientIdB1 = 'alethia_app_b1_123456789012345';

  const redirectUriA1 = 'https://app-a1.example.com/oauth/callback';
  const redirectUriA2 = 'https://app-a2.example.com/oauth/callback';
  const redirectUriB1 = 'https://app-b1.example.com/oauth/callback';

  const mockApp = (id: Types.ObjectId, orgId: Types.ObjectId, name: string, clientId: string) => ({
    _id: id,
    organizationId: orgId,
    name,
    slug: name.toLowerCase().replace(/\s+/g, '-'),
    clientId,
    status: 'ACTIVE',
    authMethods: ['PASSWORD'],
  });

  const mockUserDoc = {
    _id: userId,
    email: 'faizan@acme.com',
    displayName: 'Faizan Khan',
    status: 'ACTIVE',
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);
    vi.spyOn(ApplicationProviderConfiguration, 'findOne').mockResolvedValue(null as any);
    vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
      applicationId: appA1Id,
      uri: redirectUriA1,
    } as any);
    vi.spyOn(OAuthTransaction, 'create').mockImplementation((data: any) => Promise.resolve({
      ...data,
      transactionId: data.transactionId || 'tx_default_mock',
      save: vi.fn().mockResolvedValue(true),
    } as any));

    // Default Org A setup: user is member of Org A
    vi.spyOn(Organization, 'findById').mockImplementation((id: any) => {
      if (id.toString() === orgAId.toString()) {
        return Promise.resolve({ _id: orgAId, name: 'Acme Corp', status: 'ACTIVE' } as any);
      }
      if (id.toString() === orgBId.toString()) {
        return Promise.resolve({ _id: orgBId, name: 'Other Corp', status: 'ACTIVE' } as any);
      }
      return Promise.resolve(null as any);
    });

    vi.spyOn(OrganizationMember, 'findOne').mockImplementation((filter: any) => {
      // User belongs strictly to Org A
      if (
        filter.organizationId.toString() === orgAId.toString() &&
        filter.userId.toString() === userId.toString()
      ) {
        return Promise.resolve({ organizationId: orgAId, userId, status: 'ACTIVE' } as any);
      }
      return Promise.resolve(null as any);
    });

    vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({ status: 'ACTIVE' } as any);
    vi.spyOn(User, 'findById').mockImplementation((id: any) => {
      if (id.toString() === userId.toString()) {
        return Promise.resolve(mockUserDoc as any);
      }
      return Promise.resolve(null as any);
    });
  });

  describe('ALE-BE-055: Alethia Browser Session Security & Expiration', () => {
    it('treats missing session cookie as unauthenticated', async () => {
      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.message).toContain('Authentication required');
    });

    it('treats invalid session cookie as unauthenticated', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_invalid_entropy');

      expect(response.status).toBe(401);
      expect(response.body.error.message).toContain('Invalid or expired session');
    });

    it('rejects expired browser session', async () => {
      // FindOne will not find session because expiresAt: { $gt: new Date() } is in query
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_expired_123');

      expect(response.status).toBe(401);
    });

    it('rejects revoked browser session', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_revoked_123');

      expect(response.status).toBe(401);
    });

    it('rejects browser session if user account was suspended or deleted', async () => {
      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_suspended_user',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
      } as any);

      vi.spyOn(User, 'findById').mockResolvedValue({
        _id: userId,
        status: 'SUSPENDED',
      } as any);

      const response = await request(app)
        .get('/api/v1/users/me/sessions')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_suspended_user');

      expect(response.status).toBe(401);
    });
  });

  describe('ALE-BE-056: SSO Session Detection & Continuation', () => {
    it('detects existing browser session and provides trusted SSO details in getTransactionDetails', async () => {
      const mockTx = {
        transactionId: 'tx_sso_101',
        applicationId: appA1Id,
        clientId: clientIdA1,
        redirectUri: redirectUriA1,
        scopes: ['openid', 'profile', 'email'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(
        mockApp(appA1Id, orgAId, 'Acme Storefront', clientIdA1) as any,
      );

      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_browser_valid',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const response = await request(app)
        .get('/api/v1/oauth/transactions/tx_sso_101')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_browser_valid');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.application.name).toBe('Acme Storefront');
      expect(response.body.data.organization.name).toBe('Acme Corp');
      expect(response.body.data.sso).toBeDefined();
      expect(response.body.data.sso.available).toBe(true);
      expect(response.body.data.sso.user.email).toBe('faizan@acme.com');
      expect(response.body.data.sso.user.displayName).toBe('Faizan Khan');
    });

    it('successfully continues authorization via SSO and issues authorization code without password re-entry', async () => {
      const mockTx = {
        transactionId: 'tx_sso_continue_202',
        applicationId: appA2Id,
        organizationId: orgAId,
        clientId: clientIdA2,
        redirectUri: redirectUriA2,
        scopes: ['openid', 'profile'],
        state: 'state_sso_client',
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(
        mockApp(appA2Id, orgAId, 'Acme Analytics', clientIdA2) as any,
      );
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appA2Id,
        uri: redirectUriA2,
      } as any);

      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_browser_active',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_sso_continue_202/continue')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_browser_active');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.data.code).toBeDefined();
      expect(response.body.data.redirectUri).toContain(redirectUriA2);
      expect(response.body.data.redirectUri).toContain('code=');
      expect(response.body.data.redirectUri).toContain('state=state_sso_client');
      expect(response.body.data.user.email).toBe('faizan@acme.com');

      // Verify transaction completed
      expect(mockTx.authorizationStatus).toBe('COMPLETED');
    });

    it('rejects continue request when no active session cookie is provided', async () => {
      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_any/continue')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.message).toContain('Active session is required');
    });

    it('prevents replay: cannot continue an already completed transaction', async () => {
      const mockTx = {
        transactionId: 'tx_already_completed',
        authorizationStatus: 'COMPLETED',
        expiresAt: new Date(Date.now() + 600000),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_replay_test',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_already_completed/continue')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_replay_test');

      expect(response.status).toBe(409);
      expect(response.body.error.message).toContain('already been completed');
    });

    it('enforces prompt=login by bypassing SSO session during authorization', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(
        mockApp(appA1Id, orgAId, 'Acme Storefront', clientIdA1) as any,
      );
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appA1Id,
        uri: redirectUriA1,
      } as any);

      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_browser_valid',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const mockTx = {
        transactionId: 'tx_prompt_login',
        applicationId: appA1Id,
        clientId: clientIdA1,
        redirectUri: redirectUriA1,
        authenticationStatus: 'PENDING',
        authorizationStatus: 'PENDING',
      };
      vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockTx as any);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientIdA1}&redirect_uri=${redirectUriA1}&response_type=code&prompt=login`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_browser_valid')
        .set('Accept', 'application/json');

      expect(response.status).toBe(200);
      // Because prompt=login was supplied, session was bypassed, requiring login
      expect(response.body.data.authenticated).toBe(false);
      expect(response.body.data.hostedAuthUrl).toBeDefined();
    });

    it('enforces prompt=none by failing with login_required when no session exists', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(
        mockApp(appA1Id, orgAId, 'Acme Storefront', clientIdA1) as any,
      );
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appA1Id,
        uri: redirectUriA1,
      } as any);

      vi.spyOn(Session, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .get(`/oauth/authorize?client_id=${clientIdA1}&redirect_uri=${redirectUriA1}&response_type=code&prompt=none`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Accept', 'application/json');

      expect(response.status).toBe(403);
      expect(response.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(response.body.error.message).toContain('Login required');
    });
  });

  describe('Cross-Tenant Isolation & Multi-Tenancy Security', () => {
    it('CRITICAL SECURITY: User authenticated in Org A CANNOT SSO into Org B application', async () => {
      const mockTxB = {
        transactionId: 'tx_cross_tenant_b',
        applicationId: appB1Id,
        organizationId: orgBId,
        clientId: clientIdB1,
        redirectUri: redirectUriB1,
        scopes: ['openid'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTxB as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(
        mockApp(appB1Id, orgBId, 'Other Corp Portal', clientIdB1) as any,
      );
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appB1Id,
        uri: redirectUriB1,
      } as any);

      // Caller has valid session for Faizan (who is only a member of Org A)
      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_user_org_a',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      // 1. In getTransactionDetails, SSO should NOT be available and error should explain
      const detailsRes = await request(app)
        .get('/api/v1/oauth/transactions/tx_cross_tenant_b')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_user_org_a');

      expect(detailsRes.status).toBe(200);
      expect(detailsRes.body.data.sso.available).toBe(false);
      expect(detailsRes.body.data.sso.error).toContain('not authorized for this organization');

      // 2. Direct continue attempt must be rejected with 403 Forbidden
      const continueRes = await request(app)
        .post('/api/v1/oauth/transactions/tx_cross_tenant_b/continue')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_user_org_a');

      expect(continueRes.status).toBe(403);
      expect(continueRes.body.error.code).toBe('AUTHORIZATION_ERROR');
      expect(continueRes.body.error.message).toContain('not an active member of the organization');
    });

    it('CRITICAL SECURITY: Request parameters cannot spoof or override user identity', async () => {
      const mockTx = {
        transactionId: 'tx_spoof_attempt',
        applicationId: appA1Id,
        organizationId: orgAId,
        clientId: clientIdA1,
        redirectUri: redirectUriA1,
        scopes: ['openid'],
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(
        mockApp(appA1Id, orgAId, 'Acme Storefront', clientIdA1) as any,
      );
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appA1Id,
        uri: redirectUriA1,
      } as any);

      // Session belongs strictly to Faizan (userId)
      vi.spyOn(Session, 'findOne').mockResolvedValue({
        sessionId: 'ses_faizan',
        userId,
        status: 'ACTIVE',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      // Attacker sends body trying to spoof userId/email
      const response = await request(app)
        .post('/api/v1/oauth/transactions/tx_spoof_attempt/continue')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', 'alethia_session=ses_faizan')
        .send({
          userId: otherUserId.toString(),
          email: 'admin@acme.com',
          sub: otherUserId.toString(),
        });

      expect(response.status).toBe(200);
      // Code is minted strictly for the session owner (Faizan), ignoring spoofed request body
      expect(response.body.data.user.id).toBe(userId.toString());
      expect(response.body.data.user.email).toBe('faizan@acme.com');
    });
  });
});
