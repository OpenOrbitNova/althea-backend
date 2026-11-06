/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { User } from '../../src/modules/identity/models';
import { Application } from '../../src/modules/applications/models';
import { SigningKey } from '../../src/modules/signing/models';
import { keyManagerService } from '../../src/modules/signing/services';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 16: OpenID Connect UserInfo Endpoint (ALE-BE-046)', () => {
  const app = createApp();

  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const clientId = 'alethia_app_storefront_client_123';

  // Generate real RSA key pair for testing
  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'test_userinfo_active_kid_1';
  const mockKeyDoc = {
    kid: activeKid,
    algorithm: 'RS256',
    keyType: 'RSA',
    status: 'ACTIVE',
    publicKey: pubKeyPem,
    privateKeyEncrypted: encrypt(privKeyPem),
    isUsableForSigning: () => true,
    isUsableForVerification: () => true,
  };

  const mockUser = (status = 'ACTIVE') => ({
    _id: userId,
    email: 'faizan@example.com',
    emailVerified: true,
    displayName: 'Faizan Khan',
    firstName: 'Faizan',
    lastName: 'Khan',
    username: 'faizankhan',
    avatarUrl: 'https://example.com/avatar.png',
    status,
  });

  const mockApp = (status = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    clientId,
    status,
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    keyManagerService.clearCaches();

    vi.spyOn(SigningKey, 'findOne').mockImplementation(((query: any) => {
      const selectChain = {
        select: vi.fn().mockImplementation(() => {
          return {
            sort: vi.fn().mockResolvedValue(mockKeyDoc),
          };
        }),
      };
      if (query?.status === 'ACTIVE') {
        return selectChain as any;
      }
      if (query?.kid === activeKid) {
        return Promise.resolve(mockKeyDoc);
      }
      return Promise.resolve(null);
    }) as any);

    vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser() as any);
  });

  describe('Successful UserInfo Requests', () => {
    it('should return complete OIDC claims for openid profile email scopes', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid', 'profile', 'email'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['pragma']).toBe('no-cache');

      expect(response.body).toEqual({
        sub: userId.toString(),
        name: 'Faizan Khan',
        given_name: 'Faizan',
        family_name: 'Khan',
        preferred_username: 'faizankhan',
        picture: 'https://example.com/avatar.png',
        email: 'faizan@example.com',
        email_verified: true,
      });
    });

    it('should return only sub when only openid scope was granted', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body).toEqual({
        sub: userId.toString(),
      });
      expect(response.body.email).toBeUndefined();
      expect(response.body.name).toBeUndefined();
    });

    it('should return email claims without profile claims when openid and email are granted', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid', 'email'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body).toEqual({
        sub: userId.toString(),
        email: 'faizan@example.com',
        email_verified: true,
      });
      expect(response.body.name).toBeUndefined();
      expect(response.body.picture).toBeUndefined();
    });

    it('should return profile claims without email claims when openid and profile are granted', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid', 'profile'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body.sub).toBe(userId.toString());
      expect(response.body.name).toBe('Faizan Khan');
      expect(response.body.given_name).toBe('Faizan');
      expect(response.body.family_name).toBe('Khan');
      expect(response.body.email).toBeUndefined();
    });

    it('should support POST /oauth/userinfo with Bearer token', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
      });

      const response = await request(app)
        .post('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body.sub).toBe(userId.toString());
    });
  });

  describe('Authentication & Protocol Failures (401 Unauthorized)', () => {
    it('should reject when Authorization header is missing', async () => {
      const response = await request(app).get('/oauth/userinfo');

      expect(response.status).toBe(401);
      expect(response.headers['www-authenticate']).toContain('Bearer error="invalid_token"');
      expect(response.body.error).toBe('invalid_token');
    });

    it('should reject when Authorization header format is malformed', async () => {
      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', 'Basic dXNlcjpwYXNz');

      expect(response.status).toBe(401);
      expect(response.headers['www-authenticate']).toContain('Bearer error="invalid_token"');
      expect(response.body.error).toBe('invalid_token');
    });

    it('should reject when token is invalid or tampered', async () => {
      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', 'Bearer invalid.tampered.token');

      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_token');
    });

    it('should reject when token is expired', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
        ttlSeconds: -10, // already expired
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_token');
    });

    it('should reject when user is SUSPENDED or DEACTIVATED', async () => {
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser('SUSPENDED') as any);

      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_token');
    });

    it('should reject when client application is INACTIVE', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp('INACTIVE') as any);

      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
      });

      const response = await request(app)
        .get('/oauth/userinfo')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_token');
    });
  });

  describe('Security Invariants & Identity Isolation', () => {
    it('CRITICAL SECURITY: query parameters cannot override user identity (sub)', async () => {
      const attackerUserId = '672b1234567890abcdef9999';

      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid', 'email'],
      });

      const response = await request(app)
        .get(`/oauth/userinfo?userId=${attackerUserId}&sub=${attackerUserId}&email=attacker@evil.com`)
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      // Identity MUST come from token, NOT query parameters!
      expect(response.body.sub).toBe(userId.toString());
      expect(response.body.email).toBe('faizan@example.com');
    });
  });
});

