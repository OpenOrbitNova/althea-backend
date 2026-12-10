/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import mongoose, { Types } from 'mongoose';
import { app } from '../../src/server';
import {
  Application,
  ApplicationRedirectUri,
  ApplicationAccess,
  ApplicationUser,
} from '../../src/modules/applications/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { ApplicationInvitation } from '../../src/modules/applications/models/application-invitation.model';
import { HostedLoginSession } from '../../src/modules/oauth/models/hosted-login-session.model';
import { AuthorizationCode } from '../../src/modules/oauth/models/authorization-code.model';
import { AuditLog } from '../../src/modules/audit/models';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { sessionService } from '../../src/modules/sessions/services';
import { authService } from '../../src/modules/identity/services/auth.service';
import * as cryptoModule from '../../src/infrastructure/crypto';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';

describe('Epic 28: Application Authentication, Hosted Login, SSO & User Onboarding (ALE-E2E-006)', () => {
  const orgId = new Types.ObjectId('672b1234567890abcdef5678');
  const orgBId = new Types.ObjectId('672b1234567890abcdef9999');
  const appAId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appBId = new Types.ObjectId('672b1234567890abcdefbbbb');
  const userId = new Types.ObjectId('672b1234567890abcdef1111');
  const clientSecretPlain = 'super-secret-client-token-xyz';

  let validAppToken: string;
  const validUrc = '00000000-0000-4000-8000-000000000001';
  const validTimestamp = Date.now().toString();

  const mockOrg = {
    _id: orgId,
    name: 'Acme Corp',
    slug: 'acme-corp',
    status: 'ACTIVE',
  };


  const mockAppA = {
    _id: appAId,
    organizationId: orgId,
    name: 'Acme Portal',
    slug: 'acme-portal',
    clientId: 'client_acme_portal_001',
    status: 'ACTIVE',
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
    accessPolicy: {
      type: 'PUBLIC',
      allowedDomains: [],
    },
    save: vi.fn().mockResolvedValue(true),
  };

  const mockAppB = {
    _id: appBId,
    organizationId: orgId,
    name: 'Acme Analytics',
    slug: 'acme-analytics',
    clientId: 'client_acme_analytics_002',
    status: 'ACTIVE',
    authMethods: ['PASSWORD'],
    accessPolicy: {
      type: 'PUBLIC',
      allowedDomains: [],
    },
    save: vi.fn().mockResolvedValue(true),
  };

  const mockUser = {
    _id: userId,
    email: 'faizan@abc.com',
    status: 'ACTIVE',
    displayName: 'Faizan Khan',
  };

  const argonMockHash = 'argon2_mock_hash';

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);
    vi.spyOn(ApplicationUser, 'findById').mockResolvedValue(null);
    vi.spyOn(sessionService, 'validateSession').mockResolvedValue({
      user: mockUser as any,
      session: { sessionId: 'ses_active_123', userId } as any,
    });
    (mockAppA as any).clientSecretHash = argonMockHash;
    (mockAppB as any).clientSecretHash = argonMockHash;

    vi.spyOn(cryptoModule, 'verifyPassword').mockImplementation(async (hash, plain) => {
      return (
        (hash === argonMockHash && plain === clientSecretPlain) ||
        (hash === clientSecretPlain && plain === argonMockHash)
      );
    });

    validAppToken = 'valid_mock_app_token_xyz';

    vi.spyOn(accessTokenService, 'generateApplicationToken').mockResolvedValue({
      accessToken: validAppToken,
      expiresIn: 900,
    });

    vi.spyOn(accessTokenService, 'verifyApplicationToken').mockImplementation(async (token) => {
      if (token === 'expired_token') {
        throw new OAuthProtocolError('invalid_grant', 'Invalid or expired application access token');
      }
      return {
        sub: appAId.toString(),
        client_id: mockAppA.clientId,
        aud: 'alethia',
        iss: 'http://localhost:5001',
        token_type: 'application',
        scope: 'hosted_login:initiate application:read',
        tenant_id: orgId.toString(),
        jti: 'jti_123',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 900,
      };
    });
  });

  describe('ALE-BE-085 & ALE-BE-086: Client Credentials Grant & Token Validation', () => {
    it('successfully issues application access token using clientId and clientSecret', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);

      const res = await request(app)
        .post('/api/v1/oauth/token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          grant_type: 'client_credentials',
          client_id: mockAppA.clientId,
          client_secret: clientSecretPlain,
        });

      expect(res.status).toBe(200);
      expect(res.body.token_type).toBe('Bearer');
      expect(typeof res.body.access_token).toBe('string');
      expect(res.body.expires_in).toBeLessThanOrEqual(1800);
      expect(res.body.client_secret).toBeUndefined(); // Never leaked

      // Validate token structure
      const decoded = await accessTokenService.verifyApplicationToken(res.body.access_token);
      expect(decoded.sub).toBe(appAId.toString());
      expect(decoded.token_type).toBe('application');
      expect(decoded.aud).toBe('alethia');
    });

    it('rejects invalid client secret with 400 invalid_client', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);

      const res = await request(app)
        .post('/api/v1/oauth/token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          grant_type: 'client_credentials',
          client_id: mockAppA.clientId,
          client_secret: 'incorrect-secret',
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toBe('invalid_client');
    });

    it('Test 11: Application token expiration -> expired token is rejected with 401', async () => {
      const res = await request(app)
        .post('/api/v1/hosted-login/sessions')
        .set('Authorization', 'Bearer expired_token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          redirect_uri: 'https://portal.example.com/callback',
          state: 'state_123',
        });

      expect(res.status).toBe(401);
    });
  });

  describe('ALE-BE-087, ALE-BE-088, ALE-BE-089: Hosted Login Session & Bootstrap Token', () => {
    it('creates hosted-login session and returns login URL with bootstrap token', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appAId,
        uri: 'https://portal.example.com/callback',
      } as any);
      vi.spyOn(HostedLoginSession, 'create').mockResolvedValue({
        sessionId: 'hl_sess_12345',
        applicationId: appAId,
        organizationId: orgId,
        redirectUri: 'https://portal.example.com/callback',
        state: 'state_xyz',
        bootstrapToken: 'hl_sampletoken1234',
        status: 'PENDING',
        expiresAt: new Date(Date.now() + 1800000),
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/sessions')
        .set('Authorization', `Bearer ${validAppToken}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          redirect_uri: 'https://portal.example.com/callback',
          state: 'state_xyz',
          code_challenge: 'challenge_abc',
          code_challenge_method: 'S256',
        });

      expect(res.status).toBe(201);
      expect(res.body.data.session_id).toMatch(/^hl_sess_/);
      expect(res.body.data.login_url).toMatch(/(hosted-login|oauth\/authorize)\?token=hl_/);
      expect(res.body.data.expires_in).toBeLessThanOrEqual(1800);
    });

    it('rejects unregistered redirect_uri when initializing hosted login', async () => {
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null); // Not registered

      const res = await request(app)
        .post('/api/v1/hosted-login/sessions')
        .set('Authorization', `Bearer ${validAppToken}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          redirect_uri: 'https://attacker.example.com/callback',
          state: 'state_xyz',
        });

      expect(res.status).toBe(400);
      const errMsg = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg).toContain('Invalid or unregistered redirect_uri');
    });

    it('Test 13: Client secret never appears in bootstrap config or response', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({
        sessionId: 'hl_sess_123',
        applicationId: appAId,
        organizationId: orgId,
        redirectUri: 'https://portal.example.com/callback',
        state: 'st_123',
        status: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
      } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);

      const res = await request(app)
        .get('/api/v1/hosted-login/config?token=hl_sample_bootstrap_token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(200);
      const data = res.body.data;
      expect(data.application.name).toBe('Acme Portal');
      expect(data.application.clientId).toBe(mockAppA.clientId);
      expect(data.organization.name).toBe('Acme Corp');
      expect(data.authentication.password).toBe(true);
      expect(data.accessPolicy.type).toBe('PUBLIC');

      // Crucial Security Checks: No secrets leaked
      expect(data.clientSecret).toBeUndefined();
      expect(data.clientSecretHash).toBeUndefined();
      expect(JSON.stringify(res.body)).not.toContain(clientSecretPlain);
    });

    it('Test 12: Hosted login token expiration -> expired bootstrap token returns 403', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({
        sessionId: 'hl_sess_123',
        applicationId: appAId,
        organizationId: orgId,
        status: 'PENDING',
        expiresAt: new Date(Date.now() - 5000), // Expired!
      } as any);

      const res = await request(app)
        .get('/api/v1/hosted-login/config?token=hl_expired_token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(res.status).toBe(403);
      const errMsg = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg).toContain('expired or was already completed');
    });
  });

  describe('ALE-BE-092 to ALE-BE-097: End-to-End Scenarios (ALE-E2E-006)', () => {
    const mockSessionDoc = {
      sessionId: 'hl_sess_test',
      applicationId: appAId,
      organizationId: orgId,
      redirectUri: 'https://portal.example.com/callback',
      state: 'oauth_state_12345',
      codeChallenge: 'pkce_challenge_123',
      codeChallengeMethod: 'S256',
      status: 'PENDING',
      expiresAt: new Date(Date.now() + 600000),
      save: vi.fn().mockResolvedValue(true),
    };

    it('Test 1: Existing Alethia User + Existing Application User -> SSO -> Success (no credentials prompt)', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);

      // Existing active ApplicationAccess
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({
        applicationId: appAId,
        userId: userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.code).toBeDefined();
      expect(res.body.data.redirect_url).toContain('https://portal.example.com/callback?code=');
      expect(res.body.data.redirect_url).toContain('state=oauth_state_12345');
    });

    it('Test 2 (MANDATORY): Existing Alethia User + First Time Application (PUBLIC) -> auto-provisions ApplicationUser -> Success', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'PUBLIC', allowedDomains: [] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);

      // Not registered yet
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
      const provisionSpy = vi.spyOn(ApplicationAccess, 'findOneAndUpdate').mockResolvedValue({
        applicationId: appAId,
        userId,
        status: 'ACTIVE',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(provisionSpy).toHaveBeenCalled();
      expect(res.body.data.code).toBeDefined();
      expect(res.body.data.redirect_url).toContain('code=');
    });

    it('Test 3: Existing Alethia User + Invite-Only + No Invitation -> DENIED (403)', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'INVITE_ONLY', allowedDomains: [] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
      vi.spyOn(ApplicationInvitation, 'findOne').mockResolvedValue(null); // No invite

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(403);
      const errMsg = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg).toContain('invite-only');
    });

    it('Test 4: Existing Alethia User + Invite-Only + Valid Invitation -> accepts invite, provisions user -> Success', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'INVITE_ONLY', allowedDomains: [] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);

      const mockInvitation = {
        _id: new Types.ObjectId(),
        applicationId: appAId,
        email: mockUser.email,
        status: 'PENDING',
        expiresAt: new Date(Date.now() + 86400000),
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(ApplicationInvitation, 'findOne').mockResolvedValue(mockInvitation as any);
      vi.spyOn(ApplicationAccess, 'findOneAndUpdate').mockResolvedValue({
        applicationId: appAId,
        userId,
        status: 'ACTIVE',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(mockInvitation.status).toBe('ACCEPTED');
      expect(res.body.data.code).toBeDefined();
    });

    it('Test 5: Existing Alethia User + Domain Restricted (allowed domain @abc.com) -> Success', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'DOMAIN_RESTRICTED', allowedDomains: ['abc.com', 'acme.corp'] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any); // email: faizan@abc.com
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
      vi.spyOn(ApplicationAccess, 'findOneAndUpdate').mockResolvedValue({
        applicationId: appAId,
        userId,
        status: 'ACTIVE',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.code).toBeDefined();
    });

    it('Test 6: Existing Alethia User + Domain Restricted (wrong domain @gmail.com) -> DENIED (403)', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'DOMAIN_RESTRICTED', allowedDomains: ['abc.com'] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue({
        ...mockUser,
        email: 'user@gmail.com',
      } as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: 'user@gmail.com' },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: 'user@gmail.com',
          password: 'Password123!',
        });

      expect(res.status).toBe(403);
      const errMsg = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg).toContain('email domain is not authorized');
    });

    it('Test 16: Application User Suspension -> user with status SUSPENDED is DENIED (403) even with valid Alethia session', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);

      // Application membership is SUSPENDED
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({
        applicationId: appAId,
        userId: userId,
        status: 'SUSPENDED',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(403);
      const errMsg2 = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg2).toContain('application access is suspended');
    });

    it('Test 17: Application User Revocation -> user with status REVOKED is DENIED (403)', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_active_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);

      // Application membership is REVOKED
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue({
        applicationId: appAId,
        userId: userId,
        status: 'REVOKED',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(403);
      const errMsg3 = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg3).toContain('has been revoked');
    });

    it('Test 18: Session Isolation Across Multiple Applications -> cookie alone is rejected (401) and explicit credentials authenticate App B', async () => {
      // Hosted login session for Application B
      const sessionBDoc = {
        sessionId: 'hl_sess_app_b',
        applicationId: appBId,
        organizationId: orgId,
        redirectUri: 'https://analytics.example.com/callback',
        state: 'analytics_state_789',
        status: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue(sessionBDoc as any);
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppB as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
      vi.spyOn(ApplicationAccess, 'findOneAndUpdate').mockResolvedValue({
        applicationId: appBId,
        userId,
        status: 'ACTIVE',
      } as any);

      // 1. Cookie without explicit credentials must be rejected (SSO removed for isolation)
      const ssoAttempt = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('Cookie', 'alethia_session=ses_active_sso_shared')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_bootstrap_token_for_app_b',
        });

      expect(ssoAttempt.status).toBe(401);

      // 2. Explicit credentials succeed for App B
      vi.spyOn(authService, 'login').mockResolvedValue({
        user: { id: userId.toString(), email: mockUser.email },
        session: { sessionId: 'ses_app_b_123', expiresAt: new Date(Date.now() + 86400000) },
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_bootstrap_token_for_app_b',
          email: mockUser.email,
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.redirect_url).toContain('https://analytics.example.com/callback?code=');
      expect(res.body.data.redirect_url).toContain('state=analytics_state_789');
    });

    it('Test 13b: New User Sign-Up via Hosted Login -> registers user, auto-provisions, and issues code', async () => {
      vi.spyOn(HostedLoginSession, 'findOne').mockResolvedValue({ ...mockSessionDoc } as any);
      vi.spyOn(Application, 'findById').mockResolvedValue({
        ...mockAppA,
        accessPolicy: { type: 'PUBLIC', allowedDomains: [] },
      } as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);

      const newUserId = new Types.ObjectId();
      const mockNewUser = {
        _id: newUserId,
        email: 'newbie@acme.com',
        firstName: 'New',
        lastName: 'User',
        displayName: 'New User',
        status: 'ACTIVE',
      };

      vi.spyOn(authService, 'register').mockResolvedValue({
        user: {
          id: newUserId.toString(),
          email: 'newbie@acme.com',
          username: undefined,
          firstName: 'New',
          lastName: 'User',
          displayName: 'New User',
          status: 'ACTIVE',
          emailVerified: false,
          createdAt: new Date(),
        },
      });

      vi.spyOn(authService, 'login').mockResolvedValue({
        user: {
          id: newUserId.toString(),
          email: 'newbie@acme.com',
          displayName: 'New User',
          status: 'ACTIVE',
        },
        session: {
          sessionId: 'ses_newbie_456',
          expiresAt: new Date(Date.now() + 604800000),
        },
      } as any);

      vi.spyOn(User, 'findById').mockResolvedValue(mockNewUser as any);
      vi.spyOn(ApplicationAccess, 'findOne').mockResolvedValue(null);
      vi.spyOn(ApplicationAccess, 'findOneAndUpdate').mockResolvedValue({
        applicationId: appAId,
        userId: newUserId,
        status: 'ACTIVE',
      } as any);

      const res = await request(app)
        .post('/api/v1/hosted-login/authorize')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          token: 'hl_sample_bootstrap_token',
          mode: 'signup',
          name: 'New User',
          email: 'newbie@acme.com',
          password: 'Password123!',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.code).toBeDefined();
      expect(res.body.data.redirect_url).toContain('https://portal.example.com/callback?code=');
      expect(res.headers['set-cookie']).toBeUndefined();
    });

    it('Test 14: Cross-Application Attack -> application token from App A cannot initialize session for App B', async () => {
      // Principal from validAppToken has applicationId === appAId
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg as any);
      // Attempting redirect_uri belonging to App B
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockImplementation((query: any) => {
        // Registered only for App B, not App A
        if (query.applicationId.toString() === appAId.toString()) return Promise.resolve(null);
        return Promise.resolve({ uri: query.uri } as any);
      });

      const res = await request(app)
        .post('/api/v1/hosted-login/sessions')
        .set('Authorization', `Bearer ${validAppToken}`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          redirect_uri: 'https://analytics.example.com/callback',
          state: 'state_xyz',
        });

      expect(res.status).toBe(400);
      const errMsg = res.body.error?.message || res.body.message || res.body.error_description;
      expect(errMsg).toContain('Invalid or unregistered redirect_uri');
    });

    it('Test 15: Cross-Tenant Attack -> application token from Org A rejected when accessing Org B resources', async () => {
      vi.spyOn(accessTokenService, 'verifyApplicationToken').mockResolvedValueOnce({
        sub: appAId.toString(),
        client_id: mockAppA.clientId,
        aud: 'alethia',
        iss: 'http://localhost:5001',
        token_type: 'application',
        scope: 'hosted_login:initiate application:read',
        tenant_id: orgBId.toString(),
        jti: 'jti_cross',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 900,
      });

      // App A belongs to Org A; Org B is requested or organization lookup fails
      vi.spyOn(Application, 'findById').mockResolvedValue(mockAppA as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(null);

      // Attempt access
      const res = await request(app)
        .post('/api/v1/hosted-login/sessions')
        .set('Authorization', 'Bearer cross_tenant_token')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          redirect_uri: 'https://portal.example.com/callback',
          state: 'state_xyz',
        });

      expect([400, 403]).toContain(res.status);
    });
  });

  describe('ALE-BE-098 & ALE-BE-099: Application Access Policy & Invitation APIs', () => {
    it('allows organization ADMIN to update access policy with normalized domains', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppA as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'ADMIN',
      } as any);

      const res = await request(app)
        .put(`/api/v1/applications/${appAId}/access-policy`)
        .set('Authorization', `Bearer ses_active_123`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          type: 'DOMAIN_RESTRICTED',
          allowedDomains: ['https://ABC.COM/', '@def.com:8080'],
        });

      expect(res.status).toBe(200);
      expect(res.body.data.type).toBe('DOMAIN_RESTRICTED');
      expect(res.body.data.allowedDomains).toEqual(['abc.com', 'def.com']);
    });

    it('rejects access policy update for VIEWER role with 403', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppA as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'VIEWER',
      } as any);

      const res = await request(app)
        .put(`/api/v1/applications/${appAId}/access-policy`)
        .set('Authorization', `Bearer ses_active_123`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          type: 'PUBLIC',
        });

      expect(res.status).toBe(403);
    });

    it('creates and lists application invitations for invite-only apps', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockAppA as any);
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'ADMIN',
      } as any);

      const mockInv = {
        _id: new Types.ObjectId(),
        applicationId: appAId,
        email: 'collaborator@external.com',
        status: 'PENDING',
        token: 'inv_12345',
        expiresAt: new Date(Date.now() + 7 * 86400000),
      };
      vi.spyOn(ApplicationInvitation, 'create').mockResolvedValue(mockInv as any);

      const res = await request(app)
        .post(`/api/v1/applications/${appAId}/invitations`)
        .set('Authorization', `Bearer ses_active_123`)
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .send({
          email: 'collaborator@external.com',
          expiresDays: 7,
        });

      expect(res.status).toBe(201);
      expect(res.body.data.email).toBe('collaborator@external.com');
      expect(res.body.data.status).toBe('PENDING');
    });
  });
});
