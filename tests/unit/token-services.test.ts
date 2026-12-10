/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { idTokenService } from '../../src/modules/oauth/services/id-token.service';
import { TokenRequestValidator } from '../../src/modules/oauth/validators/token-request.validator';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';
import { keyManagerService } from '../../src/modules/signing/services/key-manager.service';
import { SigningKey } from '../../src/modules/signing/models/signing-key.model';
import { encrypt } from '../../src/infrastructure/crypto/encryption';

describe('Epic 14: Token Services Unit Tests (ALE-BE-040 & ALE-BE-041)', () => {
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const orgId = new Types.ObjectId('672b1234567890abcdefaaaa');
  const clientId = 'alethia_app_storefront_123';

  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'test_unit_kid_123';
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
  });

  describe('TokenRequestValidator', () => {
    it('should validate valid authorization_code request', () => {
      const result = TokenRequestValidator.validate({
        grant_type: 'authorization_code',
        code: 'ac_test_1234567890',
        redirect_uri: 'https://client.example.com/callback',
        client_id: clientId,
        code_verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
      });

      expect(result.grantType).toBe('authorization_code');
      expect(result.code).toBe('ac_test_1234567890');
      expect(result.redirectUri).toBe('https://client.example.com/callback');
      expect(result.clientId).toBe(clientId);
      expect(result.codeVerifier).toBe('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
    });

    it('should reject missing grant_type with invalid_request', () => {
      expect(() =>
        TokenRequestValidator.validate({
          code: 'ac_test_123',
          redirect_uri: 'https://client.example.com/cb',
          client_id: clientId,
        }),
      ).toThrow(OAuthProtocolError);
    });

    it('should reject unsupported grant_type with unsupported_grant_type', () => {
      try {
        TokenRequestValidator.validate({
          grant_type: 'password',
          code: 'ac_test_123',
          redirect_uri: 'https://client.example.com/cb',
          client_id: clientId,
        });
        expect.unreachable('Should have thrown error');
      } catch (err: any) {
        expect(err.oauthError).toBe('unsupported_grant_type');
      }
    });

    it('should reject URI fragment in redirect_uri with invalid_request', () => {
      try {
        TokenRequestValidator.validate({
          grant_type: 'authorization_code',
          code: 'ac_test_123',
          redirect_uri: 'https://client.example.com/cb#fragment',
          client_id: clientId,
        });
        expect.unreachable('Should have thrown error');
      } catch (err: any) {
        expect(err.oauthError).toBe('invalid_request');
        expect(err.errorDescription).toContain('fragment');
      }
    });
  });

  describe('AccessTokenService (ALE-BE-040)', () => {
    it('should generate valid signed access token with required claims', async () => {
      const { accessToken, expiresIn } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid', 'profile', 'email'],
        ttlSeconds: 900,
      });

      expect(accessToken).toBeDefined();
      expect(expiresIn).toBe(900);

      // Verify token
      const decoded = await accessTokenService.verifyAccessToken(accessToken);
      expect(decoded.sub).toBe(userId.toString());
      expect(decoded.aud).toBe(clientId);
      expect(decoded.tenant_id).toBe(orgId.toString());
      expect(decoded.scope).toBe('openid profile email');
      expect(decoded.jti).toMatch(/^tok_/);
      expect(decoded.exp).toBeGreaterThan(decoded.iat);
    });

    it('should reject tampered access token', async () => {
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        clientId,
        applicationId: appId,
        organizationId: orgId,
        scopes: ['openid'],
      });

      const tamperedToken = `${accessToken.slice(0, -5)}XXXXX`;
      await expect(accessTokenService.verifyAccessToken(tamperedToken)).rejects.toThrow(
        OAuthProtocolError,
      );
    });

    it('should generate HS256 token keyed to clientSecret for local client verification', async () => {
      const clientSecretA = 'sec_alethia_app_a_abcdef1234567890';
      const mockUser = {
        _id: userId,
        email: 'alex@example.com',
        displayName: 'Alex Developer',
      };

      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        organizationId: orgId,
        applicationId: appId,
        clientId,
        scopes: ['openid', 'profile', 'email'],
        clientSecret: clientSecretA,
        user: mockUser as any,
      });

      expect(accessToken).toBeDefined();

      // Verify locally with clientSecretA
      const verified = await accessTokenService.verifyAccessToken(accessToken, clientSecretA);
      expect(verified.sub).toBe(userId.toString());
      expect(verified.client_id).toBe(clientId);
      expect((verified as any).email).toBe('alex@example.com');
      expect((verified as any).name).toBe('Alex Developer');
    });

    it('Cross-App Isolation: should reject token signed with Secret A when verified with Secret B', async () => {
      const clientSecretA = 'sec_alethia_app_a_abcdef1234567890';
      const clientSecretB = 'sec_alethia_app_b_0987654321fedcba';

      const { accessToken } = await accessTokenService.generateAccessToken({
        userId,
        organizationId: orgId,
        applicationId: appId,
        clientId,
        scopes: ['openid', 'profile', 'email'],
        clientSecret: clientSecretA,
      });

      // App B attempts to verify App A's token
      await expect(accessTokenService.verifyAccessToken(accessToken, clientSecretB)).rejects.toThrow(
        OAuthProtocolError,
      );
    });
  });

  describe('IdTokenService (ALE-BE-041)', () => {
    it('should generate valid signed OIDC ID token with scope-dependent claims and nonce', async () => {
      const mockUser = {
        _id: userId,
        email: 'faizan@example.com',
        emailVerified: true,
        displayName: 'Faizan Khan',
        firstName: 'Faizan',
        lastName: 'Khan',
        avatarUrl: 'https://example.com/avatar.png',
      };

      const nonce = 'random_client_nonce_12345';
      const authTime = new Date('2026-11-06T10:00:00Z');

      const idToken = await idTokenService.generateIdToken({
        user: mockUser as any,
        clientId,
        scopes: ['openid', 'profile', 'email'],
        nonce,
        authTime,
      });

      expect(idToken).toBeDefined();

      const decoded = await idTokenService.verifyIdToken(idToken, clientId);
      expect(decoded.sub).toBe(userId.toString());
      expect(decoded.aud).toBe(clientId);
      expect(decoded.nonce).toBe(nonce);
      expect(decoded.auth_time).toBe(Math.floor(authTime.getTime() / 1000));
      expect(decoded.email).toBe('faizan@example.com');
      expect(decoded.email_verified).toBe(true);
      expect(decoded.name).toBe('Faizan Khan');
      expect(decoded.given_name).toBe('Faizan');
      expect(decoded.family_name).toBe('Khan');
      expect(decoded.picture).toBe('https://example.com/avatar.png');
    });

    it('should omit email and profile claims when not requested in scopes', async () => {
      const mockUser = {
        _id: userId,
        email: 'secret@example.com',
        displayName: 'Secret User',
      };

      const idToken = await idTokenService.generateIdToken({
        user: mockUser as any,
        clientId,
        scopes: ['openid'], // openid only
      });

      const decoded = await idTokenService.verifyIdToken(idToken, clientId);
      expect(decoded.sub).toBe(userId.toString());
      expect(decoded.aud).toBe(clientId);
      expect(decoded.email).toBeUndefined();
      expect(decoded.name).toBeUndefined();
    });
  });
});

