/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application } from '../../src/modules/applications/models';
import { Organization } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { AuthorizationCode, OAuthTransaction } from '../../src/modules/oauth/models';
import { RefreshToken } from '../../src/modules/tokens/models';
import { AuditLog } from '../../src/modules/audit/models';
import { SigningKey } from '../../src/modules/signing/models';
import { keyManagerService } from '../../src/modules/signing/services';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 14: OAuth 2.0 / OIDC Token Endpoint (ALE-BE-039 & ALE-BE-042)', () => {
  const app = createApp();

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_storefront_client_123';
  const redirectUri = 'https://client.example.com/oauth/callback';

  // RFC 7636 PKCE test vectors
  const codeVerifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const codeChallenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

  const rawCode = 'ac_valid_random_high_entropy_code_123';
  const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');

  const mockApp = (status = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Storefront',
    slug: 'acme-storefront',
    clientId,
    status,
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
  });

  const mockOrg = (status = 'ACTIVE') => ({
    _id: orgId,
    ownerId: userId,
    status,
  });

  const mockUser = (status = 'ACTIVE') => ({
    _id: userId,
    email: 'faizan@example.com',
    emailVerified: true,
    displayName: 'Faizan Khan',
    firstName: 'Faizan',
    lastName: 'Khan',
    status,
  });

  const createMockCodeDoc = (overrides = {}) => ({
    _id: new Types.ObjectId(),
    codeHash,
    clientId,
    applicationId: appId,
    organizationId: orgId,
    userId,
    sessionId: 'ses_123456',
    transactionId: 'tx_auth_123',
    redirectUri,
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    codeChallenge,
    codeChallengeMethod: 'S256',
    expiresAt: new Date(Date.now() + 60000),
    consumedAt: null,
    isExpired: () => false,
    isConsumed: () => false,
    save: vi.fn().mockResolvedValue(true),
    ...overrides,
  });

  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'test_token_active_kid_1';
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

    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(RefreshToken, 'create').mockResolvedValue({ tokenId: 'rkt_123' } as any);
    vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(null);
  });

  describe('Successful Token Exchanges (ALE-BE-039, ALE-BE-040, ALE-BE-041, ALE-BE-042)', () => {
    it('should successfully exchange authorization code via application/x-www-form-urlencoded and return OIDC token set', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);
      vi.spyOn(AuthorizationCode, 'findOneAndUpdate').mockResolvedValue({
        ...codeDoc,
        consumedAt: new Date(),
      } as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser() as any);
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue({
        transactionId: 'tx_auth_123',
        nonce: 'client_secure_nonce_abc',
      } as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['pragma']).toBe('no-cache');

      const body = response.body;
      expect(body.access_token).toBeDefined();
      expect(body.token_type).toBe('Bearer');
      expect(body.expires_in).toBe(900);
      expect(body.id_token).toBeDefined();
      expect(body.refresh_token).toBeDefined();
      expect(body.scope).toBe('openid profile email offline_access');

      // Verify no sensitive internal information leaked
      expect(body.userId).toBeUndefined();
      expect(body.passwordHash).toBeUndefined();
      expect(body._id).toBeUndefined();
    });

    it('should successfully exchange authorization code via application/json and Basic Auth', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);
      vi.spyOn(AuthorizationCode, 'findOneAndUpdate').mockResolvedValue({
        ...codeDoc,
        consumedAt: new Date(),
      } as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser() as any);

      const basicAuthHeader = `Basic ${Buffer.from(`${clientId}:client_secret_placeholder`).toString('base64')}`;

      const response = await request(app)
        .post('/api/v1/oauth/token')
        .set('Authorization', basicAuthHeader)
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(200);
      expect(response.body.access_token).toBeDefined();
      expect(response.body.token_type).toBe('Bearer');
    });
  });

  describe('RFC 6749 Protocol Validation & Error Handling', () => {
    it('should reject unsupported grant_type with 400 unsupported_grant_type', async () => {
      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'password',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('unsupported_grant_type');
      expect(response.body.error_description).toContain('Unsupported grant_type');
    });

    it('should reject missing grant_type with 400 invalid_request', async () => {
      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
      expect(response.body.error_description).toContain('grant_type');
    });

    it('should reject unknown client_id with 400 invalid_client', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: 'unknown_client',
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_client');
    });

    it('should reject inactive application with 400 unauthorized_client', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp('SUSPENDED') as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('unauthorized_client');
    });

    it('should reject expired authorization code with 400 invalid_grant', async () => {
      const expiredCodeDoc = createMockCodeDoc({
        expiresAt: new Date(Date.now() - 5000),
        isExpired: () => true,
      });

      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(expiredCodeDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('expired');
    });

    it('REPLAY PROTECTION: should reject previously consumed authorization code with 400 invalid_grant', async () => {
      const consumedDoc = createMockCodeDoc({
        consumedAt: new Date(Date.now() - 10000),
        isConsumed: () => true,
      });

      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(consumedDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('consumed');
    });

    it('should reject redirect_uri mismatch with 400 invalid_grant', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: 'https://attacker.example.com/callback',
          client_id: clientId,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('Redirect URI');
    });

    it('should reject invalid PKCE code_verifier with 400 invalid_grant', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: 'invalid_incorrect_pkce_verifier_string_value_here',
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('PKCE');
    });

    it('should reject missing PKCE code_verifier when code requires PKCE', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          // code_verifier omitted!
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
    });

    it('should reject exchange if associated user is disabled or suspended', async () => {
      const codeDoc = createMockCodeDoc();
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(codeDoc as any);
      vi.spyOn(AuthorizationCode, 'findOneAndUpdate').mockResolvedValue({
        ...codeDoc,
        consumedAt: new Date(),
      } as any);
      vi.spyOn(User, 'findById').mockResolvedValue(mockUser('SUSPENDED') as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: rawCode,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: codeVerifier,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('disabled or suspended');
    });
  });
});
