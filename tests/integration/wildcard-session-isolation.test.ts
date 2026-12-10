/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User, PasswordCredential } from '../../src/modules/identity/models';
import { Session, ApplicationSession } from '../../src/modules/sessions/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { Application, ApplicationRedirectUri, ApplicationAccess } from '../../src/modules/applications/models';
import { OAuthTransaction, AuthorizationCode } from '../../src/modules/oauth/models';
import { hashPassword } from '../../src/infrastructure/crypto';
import { AuditLog } from '../../src/modules/audit/models';

describe('Wildcard Epic: Alethia Login vs Application Login Regression (WILD-022)', () => {
  const app = createApp();
  const validUrc = '9c3b8e72-356a-4d40-bf50-13f56e09882d';
  const validTimestamp = '1710532800000';

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_storefront_client_id_123';
  const redirectUri = 'https://storefront.example.com/oauth/callback';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);
  });

  /**
   * Mandatory Test 1:
   * Login to Alethia produces an AlethiaSession ONLY.
   * It must NOT create application sessions or application tokens.
   */
  it('Mandatory Test 1: Login to Alethia creates ONLY an Alethia session (no application session, no app tokens)', async () => {
    const passwordHash = await hashPassword('ValidPassword123!');
    const mockUser = {
      _id: userId,
      email: 'shopper@example.com',
      status: 'ACTIVE',
      displayName: 'Shopper User',
      save: vi.fn().mockResolvedValue(true),
    };

    vi.spyOn(User, 'findOne').mockResolvedValue(mockUser as any);
    vi.spyOn(PasswordCredential, 'findOne').mockResolvedValue({
      userId,
      passwordHash,
      failedAttempts: 0,
      isLocked: () => false,
      verify: vi.fn().mockResolvedValue(true),
      resetFailedAttempts: vi.fn().mockResolvedValue(true),
    } as any);

    const appSessionCreateSpy = vi.spyOn(ApplicationSession, 'create');
    const sessionCreateSpy = vi.spyOn(Session, 'create').mockResolvedValue({
      sessionId: 'ses_alethia_dashboard_123',
      userId,
      status: 'ACTIVE',
      expiresAt: new Date(Date.now() + 86400000 * 7),
    } as any);

    const response = await request(app)
      .post('/api/v1/auth/login')
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .send({
        email: 'shopper@example.com',
        password: 'ValidPassword123!',
      });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe('success');
    expect(response.body.data.session.sessionId).toContain('ses_alethia_dashboard_123');

    // Alethia Session created
    expect(sessionCreateSpy).toHaveBeenCalledTimes(1);

    // Application Session was NEVER created
    expect(appSessionCreateSpy).not.toHaveBeenCalled();

    // No application tokens returned in the payload
    expect(response.body.data.accessToken).toBeUndefined();
    expect(response.body.data.code).toBeUndefined();
  });

  /**
   * Mandatory Test 2:
   * Accessing application without OAuth authorization request fails or requires authentication.
   */
  it('Mandatory Test 2: Direct call to application endpoints without valid application context fails', async () => {
    // Calling application user management without session fails with 401
    const response = await request(app)
      .get(`/api/v1/applications/${appId.toString()}/users`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp);

    expect(response.status).toBe(401);
  });

  /**
   * Mandatory Test 3:
   * Login to Alethia -> App A initiates OAuth/OIDC authorization -> SSO recognized without password prompt ->
   * Application authorization verified -> App A receives authorization code.
   */
  it('Mandatory Test 3: Existing Alethia session provides SSO into authorized application without password prompt', async () => {
    const mockApp = {
      _id: appId,
      organizationId: orgId,
      clientId,
      status: 'ACTIVE',
      name: 'Acme Store',
      slug: 'acme-store',
      authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
    };

    const mockOrg = {
      _id: orgId,
      ownerId: userId,
      status: 'ACTIVE',
    };

    vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp as any);
    vi.spyOn(Application, 'findById').mockResolvedValue(mockApp as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
    vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
      applicationId: appId,
      uri: redirectUri,
    } as any);

    // Active Alethia dashboard session
    vi.spyOn(Session, 'findOne').mockResolvedValue({
      sessionId: 'ses_shopper_active_999',
      userId,
      status: 'ACTIVE',
      expiresAt: new Date(Date.now() + 86400000),
    } as any);

    vi.spyOn(User, 'findById').mockResolvedValue({
      _id: userId,
      email: 'shopper@example.com',
      displayName: 'Shopper User',
      status: 'ACTIVE',
    } as any);

    // User is active member of Organization
    vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
      organizationId: orgId,
      userId,
      status: 'ACTIVE',
      role: 'DEVELOPER',
    } as any);

    // User has active ApplicationAccess for this application
    vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({
      applicationId: appId,
      userId,
      organizationId: orgId,
      status: 'ACTIVE',
      roles: ['customer'],
    } as any);

    const mockTx = {
      transactionId: 'tx_sso_success_123',
      applicationId: appId,
      organizationId: orgId,
      clientId,
      redirectUri,
      scopes: ['openid', 'profile'],
      state: 'client_state_sso',
      userId,
      authenticationStatus: 'AUTHENTICATED',
      authorizationStatus: 'AUTHORIZED',
      expiresAt: new Date(Date.now() + 60000),
      save: vi.fn().mockResolvedValue(true),
    };
    vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockTx as any);
    vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(mockTx as any);

    const response = await request(app)
      .get(`/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&state=client_state_sso`)
      .set('urc', validUrc)
      .set('unique-reference-code', validUrc)
      .set('clientTimestamp', validTimestamp)
      .set('x-session-id', 'ses_shopper_active_999')
      .set('Accept', 'application/json');

    expect(response.status).toBe(200);
    expect(response.body.status).toBe('success');
    expect(response.body.data.authenticated).toBe(true);
    expect(response.body.data.code).toBeDefined();
    expect(response.body.data.code).toMatch(/^ac_/);
    expect(response.body.data.redirectUri).toContain('code=ac_');
    expect(response.body.data.redirectUri).toContain('state=client_state_sso');
  });
});
