/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application } from '../../src/modules/applications/models';
import { ApplicationRedirectUri } from '../../src/modules/applications/models/redirect-uri.model';
import { Session, ApplicationSession } from '../../src/modules/sessions/models';
import { RefreshToken } from '../../src/modules/tokens/models';
import { AuditLog } from '../../src/modules/audit/models';
import { SigningKey } from '../../src/modules/signing/models';
import { keyManagerService } from '../../src/modules/signing/services';
import { idTokenService } from '../../src/modules/oauth/services/id-token.service';
import { authService } from '../../src/modules/identity/services/auth.service';
import { ForbiddenError } from '../../src/shared/errors';
import { encrypt } from '../../src/infrastructure/crypto/encryption';
import * as cryptoInfra from '../../src/infrastructure/crypto';

describe('Epic 20: Comprehensive Logout & Token Revocation Integration Tests', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const otherUserId = new Types.ObjectId('672b1234567890abcdef9999');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const otherAppId = new Types.ObjectId('672b1234567890abcdefbbbb');
  const clientId = 'storefront_client_id_123';
  const clientSecret = 'super_secret_storefront_pass_456';
  const sessionId = 'ses_logout_integration_session_1';
  const validRedirectUri = 'https://storefront.example.com/oauth/callback';

  const validUrc = '00000000-0000-4000-8000-000000000001';
  const validTimestamp = Date.now().toString();

  // Generate real RSA key pair for testing OIDC ID token hint signing & validation
  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'key_logout_test_001';
  const mockKeyDoc = {
    _id: new Types.ObjectId(),
    kid: activeKid,
    algorithm: 'RS256',
    keyType: 'RSA',
    status: 'ACTIVE',
    publicKey: pubKeyPem,
    privateKeyEncrypted: encrypt(privKeyPem),
    isUsableForSigning: () => true,
    isUsableForVerification: () => true,
  };

  const rawRefreshToken = 'rt_test_refresh_entropy_token_987654321';

  const mockApp = (status = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    clientId,
    status,
    clientSecretHash: 'argon2_hashed_secret',
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    keyManagerService.clearCaches();

    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
    vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);

    vi.spyOn(SigningKey, 'find').mockReturnValue({
      sort: vi.fn().mockResolvedValue([mockKeyDoc]),
    } as any);

    vi.spyOn(SigningKey, 'findOne').mockImplementation(((query: any) => {
      const selectChain = {
        select: vi.fn().mockImplementation(() => {
          return {
            sort: vi.fn().mockResolvedValue(mockKeyDoc),
          };
        }),
      };

      if (query.status === 'ACTIVE') {
        return selectChain as any;
      }
      if (query.kid === activeKid) {
        return Promise.resolve(mockKeyDoc);
      }
      return Promise.resolve(null);
    }) as any);
  });

  // =========================================================================
  // ALE-BE-057: Current Session Logout (POST /api/v1/auth/logout)
  // =========================================================================
  describe('ALE-BE-057: POST /api/v1/auth/logout', () => {
    it('should revoke active session, cascade to refresh tokens and app sessions, and clear cookies', async () => {
      const mockSession = {
        sessionId,
        userId,
        applicationId: appId,
        organizationId: orgId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
      const refreshUpdateSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const appSessionUpdateSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('Cookie', [`alethia_session=${sessionId}`]);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.message).toBe('Logged out successfully');

      // Verify session revocation
      expect(mockSession.status).toBe('REVOKED');
      expect(mockSession.save).toHaveBeenCalled();

      // Verify cascading invalidation
      expect(refreshUpdateSpy).toHaveBeenCalledWith(
        { sessionId, status: { $ne: 'REVOKED' } },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(appSessionUpdateSpy).toHaveBeenCalledWith(
        { sessionId, status: { $ne: 'REVOKED' } },
        expect.objectContaining({ status: 'REVOKED' }),
      );

      // Verify audit logging
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'LOGOUT',
          userId,
        }),
      );

      // Verify cookies cleared
      const setCookie = response.headers['set-cookie'];
      expect(setCookie).toBeDefined();
      const cookieStr = Array.isArray(setCookie) ? setCookie.join(';') : setCookie;
      expect(cookieStr).toContain('alethia_session=;');
      expect(cookieStr).toContain('refreshToken=;');
    });

    it('should support idempotent logout when session was already revoked', async () => {
      const mockRevokedSession = {
        sessionId,
        userId,
        status: 'REVOKED',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockRevokedSession as any);
      const refreshUpdateSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp)
        .set('x-session-id', sessionId);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      // Should not re-save or re-revoke
      expect(mockRevokedSession.save).not.toHaveBeenCalled();
      expect(refreshUpdateSpy).not.toHaveBeenCalled();
    });

    it('should reject logout when unauthenticated (no session cookie or header)', async () => {
      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('urc', validUrc)
        .set('unique-reference-code', validUrc)
        .set('clientTimestamp', validTimestamp);

      expect(response.status).toBe(401);
      expect(response.body.error.code).toBe('AUTHENTICATION_ERROR');
    });

    it('should enforce user session ownership (cannot log out another users session)', async () => {
      const mockForeignSession = {
        sessionId,
        userId: otherUserId, // Owned by other user!
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(Session, 'findOne').mockResolvedValue(mockForeignSession as any);

      await expect(
        authService.logout(sessionId, userId.toString()),
      ).rejects.toThrow(ForbiddenError);
    });
  });

  // =========================================================================
  // ALE-BE-058: OAuth Revocation Endpoint (POST /oauth/revoke) per RFC 7009
  // =========================================================================
  describe('ALE-BE-058: POST /oauth/revoke (RFC 7009)', () => {
    it('should revoke refresh token family via HTTP Basic Auth', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(true);

      const mockTokenDoc = {
        tokenId: 'rkt_123',
        applicationId: appId,
        familyId: 'fam_123',
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockTokenDoc as any);
      const updateManySpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const auditSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const basicCreds = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');

      const response = await request(app)
        .post('/oauth/revoke')
        .set('Authorization', `Basic ${basicCreds}`)
        .send({
          token: rawRefreshToken,
          token_type_hint: 'refresh_token',
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['pragma']).toBe('no-cache');

      expect(mockTokenDoc.status).toBe('REVOKED');
      expect(updateManySpy).toHaveBeenCalledWith(
        { familyId: 'fam_123' },
        expect.objectContaining({ status: 'REVOKED' }),
      );
      expect(auditSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'TOKEN_REVOKED',
          userId,
        }),
      );
    });

    it('should revoke refresh token family via request body client credentials', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(true);

      const mockTokenDoc = {
        tokenId: 'rkt_123',
        applicationId: appId,
        familyId: 'fam_123',
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockTokenDoc as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/oauth/revoke')
        .send({
          client_id: clientId,
          client_secret: clientSecret,
          token: rawRefreshToken,
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
    });

    it('should reject with 401 invalid_client when client authentication fails', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(false); // Wrong password!

      const response = await request(app)
        .post('/oauth/revoke')
        .send({
          client_id: clientId,
          client_secret: 'invalid_pass',
          token: rawRefreshToken,
        });

      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_client');
      expect(response.headers['www-authenticate']).toBe('Basic');
    });

    it('should reject with 400 invalid_request when token parameter is missing', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(true);

      const response = await request(app)
        .post('/oauth/revoke')
        .send({
          client_id: clientId,
          client_secret: clientSecret,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
      expect(response.body.error_description).toContain('token parameter is required');
    });

    it('should return 200 OK for unknown or expired tokens without leaking status (RFC 7009)', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(true);
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(null); // Unknown token

      const response = await request(app)
        .post('/oauth/revoke')
        .send({
          client_id: clientId,
          client_secret: clientSecret,
          token: 'rt_unknown_nonexistent_token',
        });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
    });

    it('should reject with 403 unauthorized_client when attempting to revoke another clients token', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(cryptoInfra, 'verifyPassword').mockResolvedValue(true);

      const mockTokenDoc = {
        tokenId: 'rkt_123',
        applicationId: otherAppId, // Belongs to a different app!
        familyId: 'fam_other_123',
        status: 'ACTIVE',
      };

      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(mockTokenDoc as any);

      const response = await request(app)
        .post('/oauth/revoke')
        .send({
          client_id: clientId,
          client_secret: clientSecret,
          token: rawRefreshToken,
        });

      expect(response.status).toBe(403);
      expect(response.body.error).toBe('unauthorized_client');
      expect(response.body.error_description).toContain('Token was not issued to this client');
    });
  });

  // =========================================================================
  // ALE-BE-059: OpenID Connect RP-Initiated Logout (GET & POST /oidc/logout)
  // =========================================================================
  describe('ALE-BE-059: OpenID Connect RP-Initiated Logout (/oidc/logout)', () => {
    it('should validate registered post_logout_redirect_uri and redirect user-agent (GET)', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: validRedirectUri,
      } as any);

      const mockSession = {
        sessionId,
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .get('/oidc/logout')
        .query({
          client_id: clientId,
          post_logout_redirect_uri: validRedirectUri,
          state: 'client_state_xyz123',
        })
        .set('Cookie', [`alethia_session=${sessionId}`]);

      expect(response.status).toBe(302);
      expect(response.headers['location']).toBe(`${validRedirectUri}?state=client_state_xyz123`);

      // Verify cookie cleared
      const setCookie = response.headers['set-cookie'];
      expect(setCookie).toBeDefined();
    });

    it('should support POST /oidc/logout and redirect with state', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: validRedirectUri,
      } as any);

      const response = await request(app)
        .post('/oidc/logout')
        .send({
          client_id: clientId,
          post_logout_redirect_uri: validRedirectUri,
          state: 'state_post_abc',
        });

      expect(response.status).toBe(302);
      expect(response.headers['location']).toBe(`${validRedirectUri}?state=state_post_abc`);
    });

    it('should cryptographically validate id_token_hint and extract client and subject', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue({
        applicationId: appId,
        uri: validRedirectUri,
      } as any);

      // Generate a valid RS256 signed ID token hint
      const mockUserObj = {
        _id: userId,
        email: 'alice@example.com',
        displayName: 'Alice Liddell',
      };
      const idTokenHint = await idTokenService.generateIdToken({
        user: mockUserObj as any,
        clientId,
        scopes: ['openid', 'profile', 'email'],
      });

      const mockSession = {
        sessionId,
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .get('/oidc/logout')
        .query({
          id_token_hint: idTokenHint,
          post_logout_redirect_uri: validRedirectUri,
        })
        .set('Cookie', [`alethia_session=${sessionId}`]);

      expect(response.status).toBe(302);
      expect(response.headers['location']).toBe(validRedirectUri);
      expect(mockSession.status).toBe('REVOKED');
    });

    it('should reject invalid id_token_hint with 400 invalid_request', async () => {
      const response = await request(app)
        .get('/oidc/logout')
        .query({
          id_token_hint: 'corrupt.id.token',
          post_logout_redirect_uri: validRedirectUri,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
      expect(response.body.error_description).toContain('Invalid id_token_hint');
    });

    it('should enforce Open Redirect Defense: reject unregistered post_logout_redirect_uri with 400', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(ApplicationRedirectUri, 'findOne').mockResolvedValue(null); // NOT registered!

      const response = await request(app)
        .get('/oidc/logout')
        .query({
          client_id: clientId,
          post_logout_redirect_uri: 'https://evil-attacker.com/malicious/callback',
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request_uri');
      expect(response.body.error_description).toContain('not registered for this application');
    });

    it('should enforce Open Redirect Defense: reject post_logout_redirect_uri with fragment (#) with 400', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);

      const response = await request(app)
        .get('/oidc/logout')
        .query({
          client_id: clientId,
          post_logout_redirect_uri: 'https://storefront.example.com/oauth/callback#malicious-fragment',
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
      expect(response.body.error_description).toContain('must not contain a fragment identifier');
    });

    it('should reject post_logout_redirect_uri when client cannot be identified', async () => {
      const response = await request(app)
        .get('/oidc/logout')
        .query({
          post_logout_redirect_uri: validRedirectUri,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
      expect(response.body.error_description).toContain('client_id or id_token_hint is required');
    });

    it('should return 200 OK for JSON API caller when no post_logout_redirect_uri is provided', async () => {
      const mockSession = {
        sessionId,
        userId,
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };
      vi.spyOn(Session, 'findOne').mockResolvedValue(mockSession as any);
      vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);

      const response = await request(app)
        .get('/oidc/logout')
        .set('Accept', 'application/json')
        .set('Cookie', [`alethia_session=${sessionId}`]);

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('success');
      expect(response.body.message).toBe('Logged out successfully');
    });
  });
});
