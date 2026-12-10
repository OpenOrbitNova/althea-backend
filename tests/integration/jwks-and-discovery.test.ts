/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { importJWK, jwtVerify, decodeProtectedHeader } from 'jose';
import { createApp } from '../../src/server';
import { SigningKey } from '../../src/modules/signing/models/signing-key.model';
import { keyManagerService } from '../../src/modules/signing/services/key-manager.service';
import { encrypt } from '../../src/infrastructure/crypto/encryption';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { idTokenService } from '../../src/modules/oauth/services/id-token.service';

describe('Epic 15: JWKS and OIDC Discovery Endpoints (ALE-BE-044 & ALE-BE-045)', () => {
  const app = createApp();

  // Generate real RSA key pair for testing
  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'key_2026_active_001';
  const retiringKid = 'key_2026_retiring_002';

  const mockActiveDoc = {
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

  const mockRetiringDoc = {
    _id: new Types.ObjectId(),
    kid: retiringKid,
    algorithm: 'RS256',
    keyType: 'RSA',
    status: 'RETIRING',
    publicKey: pubKeyPem,
    privateKeyEncrypted: encrypt(privKeyPem),
    isUsableForSigning: () => false,
    isUsableForVerification: () => true,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    keyManagerService.clearCaches();

    vi.spyOn(SigningKey, 'find').mockReturnValue({
      sort: vi.fn().mockResolvedValue([mockActiveDoc, mockRetiringDoc]),
    } as any);

    vi.spyOn(SigningKey, 'findOne').mockImplementation(((query: any) => {
      const selectChain = {
        select: vi.fn().mockImplementation(() => {
          return {
            sort: vi.fn().mockResolvedValue(mockActiveDoc),
          };
        }),
      };

      if (query.status === 'ACTIVE') {
        return selectChain as any;
      }
      if (query.kid === activeKid) {
        return Promise.resolve(mockActiveDoc);
      }
      if (query.kid === retiringKid) {
        return Promise.resolve(mockRetiringDoc);
      }
      return Promise.resolve(null);
    }) as any);
  });

  describe('GET /.well-known/jwks.json (ALE-BE-044)', () => {
    it('should return valid RFC 7517 JSON Web Key Set containing active and retiring public keys', async () => {
      const response = await request(app).get('/.well-known/jwks.json');

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toContain('application/json');
      expect(response.headers['cache-control']).toBe('public, max-age=3600, stale-while-revalidate=600');
      expect(response.headers['etag']).toBeDefined();

      const { keys } = response.body;
      expect(Array.isArray(keys)).toBe(true);
      expect(keys.length).toBe(2);

      const activeKey = keys.find((k: any) => k.kid === activeKid);
      expect(activeKey).toBeDefined();
      expect(activeKey.kty).toBe('RSA');
      expect(activeKey.use).toBe('sig');
      expect(activeKey.alg).toBe('RS256');
      expect(activeKey.n).toBeDefined();
      expect(activeKey.e).toBe('AQAB');

      // CRITICAL SECURITY: Ensure private parameters are never exposed
      expect(activeKey.d).toBeUndefined();
      expect(activeKey.p).toBeUndefined();
      expect(activeKey.q).toBeUndefined();
      expect(activeKey.dp).toBeUndefined();
      expect(activeKey.dq).toBeUndefined();
      expect(activeKey.qi).toBeUndefined();

      const retiringKey = keys.find((k: any) => k.kid === retiringKid);
      expect(retiringKey).toBeDefined();
      expect(retiringKey.kty).toBe('RSA');
    });

    it('should support conditional GET with ETag (304 Not Modified)', async () => {
      const initialResponse = await request(app).get('/.well-known/jwks.json');
      const etag = initialResponse.headers['etag'];

      const cachedResponse = await request(app)
        .get('/.well-known/jwks.json')
        .set('If-None-Match', etag);

      expect(cachedResponse.status).toBe(304);
    });

    it('should be accessible via alternative routes /oauth/.well-known/jwks.json', async () => {
      const response = await request(app).get('/oauth/.well-known/jwks.json');
      expect(response.status).toBe(200);
      expect(response.body.keys).toHaveLength(2);
    });
  });

  describe('GET /.well-known/openid-configuration (ALE-BE-045)', () => {
    it('should return valid OpenID Connect Discovery document matching server configuration', async () => {
      const response = await request(app).get('/.well-known/openid-configuration');

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toContain('application/json');
      expect(response.headers['cache-control']).toBe('public, max-age=3600');

      const config = response.body;
      expect(config.issuer).toBeDefined();
      expect(config.authorization_endpoint).toBe(`${config.issuer}/oauth/authorize`);
      expect(config.token_endpoint).toBe(`${config.issuer}/oauth/token`);
      expect(config.userinfo_endpoint).toBe(`${config.issuer}/oauth/userinfo`);
      expect(config.revocation_endpoint).toBe(`${config.issuer}/oauth/revoke`);
      expect(config.end_session_endpoint).toBe(`${config.issuer}/oidc/logout`);
      expect(config.jwks_uri).toBe(`${config.issuer}/.well-known/jwks.json`);

      // Protocols and algorithms
      expect(config.response_types_supported).toEqual(['code']);
      expect(config.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
      expect(config.subject_types_supported).toEqual(['public']);
      expect(config.id_token_signing_alg_values_supported).toEqual(['RS256']);
      expect(config.scopes_supported).toEqual(expect.arrayContaining(['openid', 'profile', 'email']));
      expect(config.code_challenge_methods_supported).toEqual(['S256', 'plain']);
      expect(config.token_endpoint_auth_methods_supported).toEqual(['client_secret_basic', 'client_secret_post']);
    });

    it('should support conditional GET with ETag (304 Not Modified)', async () => {
      const initialResponse = await request(app).get('/.well-known/openid-configuration');
      const etag = initialResponse.headers['etag'];

      const cachedResponse = await request(app)
        .get('/.well-known/openid-configuration')
        .set('If-None-Match', etag);

      expect(cachedResponse.status).toBe(304);
    });
  });

  describe('End-to-End Client Flow: Token Generation & Public JWKS Signature Verification', () => {
    it('a client application should be able to fetch JWKS and independently verify an ID token', async () => {
      // 1. Alethia issues an OIDC ID token
      const mockUser = {
        _id: new Types.ObjectId('672b1234567890abcdef1234'),
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice Smith',
      };

      const idToken = await idTokenService.generateIdToken({
        user: mockUser as any,
        clientId: 'client_storefront_app',
        scopes: ['openid', 'profile', 'email'],
        nonce: 'secure_nonce_12345',
      });

      expect(idToken).toBeDefined();

      // 2. Client inspects header to find kid
      const header = decodeProtectedHeader(idToken);
      expect(header.alg).toBe('RS256');
      expect(header.kid).toBe(activeKid);

      // 3. Client calls GET /.well-known/jwks.json
      const jwksRes = await request(app).get('/.well-known/jwks.json');
      expect(jwksRes.status).toBe(200);

      // 4. Client finds matching key by kid
      const matchedJwk = jwksRes.body.keys.find((k: any) => k.kid === header.kid);
      expect(matchedJwk).toBeDefined();

      // 5. Client imports public key using standard jose library
      const publicKey = await importJWK(matchedJwk, 'RS256');

      // 6. Client cryptographically verifies the token using only the JWKS public key
      const verified = await jwtVerify(idToken, publicKey, {
        audience: 'client_storefront_app',
      });

      expect(verified.payload.sub).toBe(mockUser._id.toString());
      expect(verified.payload.email).toBe('alice@example.com');
      expect(verified.payload.name).toBe('Alice Smith');
      expect(verified.payload.nonce).toBe('secure_nonce_12345');
    });

    it('a client application should be able to fetch JWKS and independently verify an Access token', async () => {
      // 1. Alethia issues an access token
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId: new Types.ObjectId('672b1234567890abcdef1234'),
        clientId: 'client_storefront_app',
        applicationId: new Types.ObjectId('672b1234567890abcdefcccc'),
        organizationId: new Types.ObjectId('672b1234567890abcdefaaaa'),
        scopes: ['openid', 'profile'],
      });

      // 2. Client inspects header
      const header = decodeProtectedHeader(accessToken);
      expect(header.alg).toBe('RS256');
      expect(header.typ).toBe('at+jwt');
      expect(header.kid).toBe(activeKid);

      // 3. Client fetches JWKS
      const jwksRes = await request(app).get('/.well-known/jwks.json');
      const matchedJwk = jwksRes.body.keys.find((k: any) => k.kid === header.kid);
      const publicKey = await importJWK(matchedJwk, 'RS256');

      // 4. Client verifies access token
      const verified = await jwtVerify(accessToken, publicKey, {
        audience: 'client_storefront_app',
      });

      expect(verified.payload.sub).toBe('672b1234567890abcdef1234');
      expect(verified.payload.tenant_id).toBe('672b1234567890abcdefaaaa');
      expect(verified.payload.scope).toBe('openid profile');
    });
  });
});

