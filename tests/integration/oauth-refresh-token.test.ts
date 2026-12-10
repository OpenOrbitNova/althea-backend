/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/server';
import { Application } from '../../src/modules/applications/models';
import { Organization } from '../../src/modules/organizations/models';
import { User } from '../../src/modules/identity/models';
import { Session, ApplicationSession } from '../../src/modules/sessions/models';
import { RefreshToken } from '../../src/modules/tokens/models';
import { AuditLog } from '../../src/modules/audit/models';
import { SigningKey } from '../../src/modules/signing/models';
import { keyManagerService } from '../../src/modules/signing/services';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 17: Refresh Token Grant & Rotation Integration Tests (ALE-BE-047 to ALE-BE-050)', () => {
  const app = createApp();

  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_storefront_client_123';
  const sessionId = 'ses_active_session_456';
  const familyId = 'fam_lineage_test_789';

  const rawRT1 = 'rt_original_token_value_entropy_1111111111';
  const hashRT1 = crypto.createHash('sha256').update(rawRT1).digest('hex');

  const rawRT2 = 'rt_rotated_token_value_entropy_2222222222';

  const mockApp = (status = 'ACTIVE') => ({
    _id: appId,
    organizationId: orgId,
    name: 'Acme Storefront',
    slug: 'acme-storefront',
    clientId,
    status,
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
    clientSecretHash: 'mock_secret_hash',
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

  const createMockTokenDoc = (rawToken: string, status: any = 'ACTIVE', overrides = {}) => {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    return {
      _id: new Types.ObjectId(),
      tokenId: `rkt_${crypto.randomBytes(8).toString('hex')}`,
      sessionId,
      userId,
      applicationId: appId,
      organizationId: orgId,
      tokenHash,
      familyId,
      status,
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      issuedAt: new Date(),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      isExpired: () => status === 'EXPIRED',
      isConsumed: () => status === 'USED',
      save: vi.fn().mockResolvedValue(true),
      ...overrides,
    };
  };

  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'test_token_active_kid_rt';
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
      if (query.status === 'ACTIVE') {
        return selectChain as any;
      }
      if (query.kid === activeKid) {
        return Promise.resolve(mockKeyDoc);
      }
      return Promise.resolve(null);
    }) as any);

    vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp() as any);
    vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg() as any);
    vi.spyOn(User, 'findById').mockResolvedValue(mockUser() as any);
    vi.spyOn(Session, 'findOne').mockResolvedValue({ sessionId, status: 'ACTIVE' } as any);
    vi.spyOn(ApplicationSession, 'findOne').mockResolvedValue({ sessionId, status: 'ACTIVE' } as any);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  describe('Successful Refresh & Rotation (ALE-BE-048 & ALE-BE-049)', () => {
    it('exchanges RT1 for new access_token, id_token, and rotated RT2 via application/x-www-form-urlencoded', async () => {
      const tokenDoc1 = createMockTokenDoc(rawRT1, 'ACTIVE');

      vi.spyOn(RefreshToken, 'findOne').mockImplementation(((query: any) => {
        if (query.tokenHash === hashRT1) return Promise.resolve(tokenDoc1);
        return Promise.resolve(null);
      }) as any);

      vi.spyOn(RefreshToken, 'findOneAndUpdate').mockImplementation(((query: any) => {
        if (query.status === 'ACTIVE') {
          return Promise.resolve({
            ...tokenDoc1,
            status: 'USED',
            lastUsedAt: new Date(),
            save: vi.fn().mockResolvedValue(true),
          });
        }
        return Promise.resolve(null);
      }) as any);

      const createdDoc = createMockTokenDoc(rawRT2, 'ACTIVE');
      vi.spyOn(RefreshToken, 'create').mockResolvedValue(createdDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['pragma']).toBe('no-cache');
      expect(response.body).toHaveProperty('access_token');
      expect(response.body).toHaveProperty('id_token');
      expect(response.body).toHaveProperty('refresh_token');
      expect(response.body.token_type).toBe('Bearer');
      expect(response.body.refresh_token).toMatch(/^rt_/);
      expect(response.body.scope).toBe('openid profile email offline_access');
    });

    it('exchanges via application/json and supports scope downscoping', async () => {
      const tokenDoc1 = createMockTokenDoc(rawRT1, 'ACTIVE');

      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(tokenDoc1 as any);
      vi.spyOn(RefreshToken, 'findOneAndUpdate').mockResolvedValue({
        ...tokenDoc1,
        status: 'USED',
        lastUsedAt: new Date(),
        save: vi.fn().mockResolvedValue(true),
      } as any);

      const createdDoc = createMockTokenDoc(rawRT2, 'ACTIVE', { scopes: ['openid', 'profile'] });
      vi.spyOn(RefreshToken, 'create').mockResolvedValue(createdDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .set('Content-Type', 'application/json')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
          scope: 'openid profile',
        });

      expect(response.status).toBe(200);
      expect(response.body.scope).toBe('openid profile');
      expect(response.body).toHaveProperty('id_token');
    });
  });

  describe('ALE-BE-050: Reuse Detection and Compromise Mitigation', () => {
    it('detects presentation of USED refresh token, revokes entire family, revokes session, and logs audit', async () => {
      const usedDoc = createMockTokenDoc(rawRT1, 'USED');

      vi.spyOn(RefreshToken, 'findOne').mockImplementation(((query: any) => {
        if (query.tokenHash === hashRT1) return Promise.resolve(usedDoc);
        return Promise.resolve(null);
      }) as any);

      const updateTokensSpy = vi.spyOn(RefreshToken, 'updateMany').mockResolvedValue({} as any);
      const updateSessionsSpy = vi.spyOn(Session, 'updateMany').mockResolvedValue({} as any);
      const updateAppSessionsSpy = vi.spyOn(ApplicationSession, 'updateMany').mockResolvedValue({} as any);
      const auditLogSpy = vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('Refresh token reuse detected');

      // Verify entire family was revoked
      expect(updateTokensSpy).toHaveBeenCalledWith(
        { familyId },
        expect.objectContaining({ status: 'REVOKED' }),
      );

      // Verify active user sessions were revoked
      expect(updateSessionsSpy).toHaveBeenCalledWith(
        { sessionId },
        expect.objectContaining({ status: 'REVOKED', revokedReason: 'Refresh token reuse detected' }),
      );
      expect(updateAppSessionsSpy).toHaveBeenCalledWith(
        { sessionId },
        expect.objectContaining({ status: 'REVOKED', revokedReason: 'Refresh token reuse detected' }),
      );

      // Verify audit event
      expect(auditLogSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'REFRESH_TOKEN_REUSE_DETECTED',
          status: 'FAILURE',
        }),
      );
    });
  });

  describe('Validation & Boundary Protection Failures', () => {
    it('rejects missing refresh_token parameter', async () => {
      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
    });

    it('rejects unknown refresh token', async () => {
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(null);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: 'rt_unknown_nonexistent_token',
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toBe('Invalid refresh token');
    });

    it('rejects revoked refresh token', async () => {
      const revokedDoc = createMockTokenDoc(rawRT1, 'REVOKED');
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(revokedDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toBe('Refresh token has been revoked');
    });

    it('rejects expired refresh token', async () => {
      const expiredDoc = createMockTokenDoc(rawRT1, 'EXPIRED');
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(expiredDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toBe('Refresh token has expired');
    });

    it('rejects when requested scope is not a subset of original scopes', async () => {
      const tokenDoc = createMockTokenDoc(rawRT1, 'ACTIVE', { scopes: ['openid', 'profile'] });
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(tokenDoc as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
          scope: 'openid profile admin_write',
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_scope');
    });

    it('rejects when client application is inactive', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue(mockApp('SUSPENDED') as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('unauthorized_client');
    });

    it('rejects when tenant organization is inactive', async () => {
      vi.spyOn(Organization, 'findById').mockResolvedValue(mockOrg('SUSPENDED') as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('unauthorized_client');
    });

    it('rejects when session is revoked', async () => {
      const tokenDoc = createMockTokenDoc(rawRT1, 'ACTIVE');
      vi.spyOn(RefreshToken, 'findOne').mockResolvedValue(tokenDoc as any);
      vi.spyOn(Session, 'findOne').mockResolvedValue({ sessionId, status: 'REVOKED' } as any);

      const response = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: rawRT1,
          client_id: clientId,
        });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_grant');
      expect(response.body.error_description).toContain('Associated session is inactive or revoked');
    });
  });
});
