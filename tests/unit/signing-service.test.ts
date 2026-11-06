/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { SignJWT, decodeProtectedHeader } from 'jose';
import { signingService } from '../../src/modules/signing/services/signing.service';
import { keyManagerService } from '../../src/modules/signing/services/key-manager.service';
import { SigningKey } from '../../src/modules/signing/models/signing-key.model';
import { encrypt } from '../../src/infrastructure/crypto/encryption';
import { OAuthProtocolError } from '../../src/modules/oauth/errors/oauth-protocol.error';

describe('Epic 15: Signing Service & Verification Hardening (ALE-BE-043)', () => {
  // Generate real RSA key pair for testing
  const { publicKey: pubKeyPem, privateKey: privKeyPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const activeKid = 'test_active_key_1';
  const retiringKid = 'test_retiring_key_2';
  const retiredKid = 'test_retired_key_3';

  const mockActiveDoc = {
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
    kid: retiringKid,
    algorithm: 'RS256',
    keyType: 'RSA',
    status: 'RETIRING',
    publicKey: pubKeyPem,
    privateKeyEncrypted: encrypt(privKeyPem),
    isUsableForSigning: () => false,
    isUsableForVerification: () => true,
  };

  const mockRetiredDoc = {
    kid: retiredKid,
    algorithm: 'RS256',
    keyType: 'RSA',
    status: 'RETIRED',
    publicKey: pubKeyPem,
    privateKeyEncrypted: encrypt(privKeyPem),
    isUsableForSigning: () => false,
    isUsableForVerification: () => false,
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    keyManagerService.clearCaches();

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
      if (query.kid === retiredKid) {
        return Promise.resolve(mockRetiredDoc);
      }
      return Promise.resolve(null);
    }) as any);
  });

  describe('JWT Signing with Asymmetric RS256 Key', () => {
    it('should sign token using active private key and include RS256 alg and kid in header', async () => {
      const payload = {
        sub: 'user_12345',
        tenant_id: 'org_67890',
        scope: 'openid profile email',
      };

      const token = await signingService.sign(payload, {
        typ: 'at+jwt',
        issuer: 'https://auth.alethia.com',
        audience: 'client_storefront',
        expiresIn: 900,
      });

      expect(token).toBeDefined();

      const header = decodeProtectedHeader(token);
      expect(header.alg).toBe('RS256');
      expect(header.typ).toBe('at+jwt');
      expect(header.kid).toBe(activeKid);

      // Verify token
      const verified = await signingService.verify(token, {
        issuer: 'https://auth.alethia.com',
        audience: 'client_storefront',
      });

      expect(verified.payload.sub).toBe('user_12345');
      expect(verified.payload.tenant_id).toBe('org_67890');
      expect(verified.payload.iss).toBe('https://auth.alethia.com');
      expect(verified.payload.aud).toBe('client_storefront');
    });
  });

  describe('Cryptographic & Protocol Attack Mitigations', () => {
    it('ALGORITHM CONFUSION: should reject tokens with symmetric HS256 algorithm', async () => {
      const fakeHmacKey = crypto.randomBytes(32);
      const forgedToken = await new SignJWT({ sub: 'attacker' })
        .setProtectedHeader({ alg: 'HS256', kid: activeKid })
        .sign(fakeHmacKey);

      await expect(
        signingService.verify(forgedToken, {
          allowedAlgorithms: ['RS256'],
        }),
      ).rejects.toThrow(OAuthProtocolError);

      await expect(
        signingService.verify(forgedToken, {
          allowedAlgorithms: ['RS256'],
        }),
      ).rejects.toThrow(/unsupported or disallowed signing algorithm/i);
    });

    it('ALGORITHM CONFUSION: should reject tokens with alg: none', async () => {
      const forgedHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT', kid: activeKid })).toString('base64url');
      const forgedPayload = Buffer.from(JSON.stringify({ sub: 'admin' })).toString('base64url');
      const forgedToken = `${forgedHeader}.${forgedPayload}.`;

      await expect(
        signingService.verify(forgedToken),
      ).rejects.toThrow(OAuthProtocolError);
    });

    it('KEY CONFUSION: should reject token when kid is missing from header', async () => {
      const privKey = crypto.createPrivateKey(privKeyPem);
      const tokenWithoutKid = await new SignJWT({ sub: 'test' })
        .setProtectedHeader({ alg: 'RS256' }) // no kid
        .sign(privKey);

      await expect(
        signingService.verify(tokenWithoutKid),
      ).rejects.toThrow(/missing kid in jwt header/i);
    });

    it('KEY CONFUSION: should reject token when kid does not exist in Alethia key infrastructure', async () => {
      const privKey = crypto.createPrivateKey(privKeyPem);
      const tokenUnknownKid = await new SignJWT({ sub: 'test' })
        .setProtectedHeader({ alg: 'RS256', kid: 'unknown_attacker_kid_999' })
        .sign(privKey);

      await expect(
        signingService.verify(tokenUnknownKid),
      ).rejects.toThrow(/unknown, expired, or retired/i);
    });

    it('TAMPERING: should reject modified payload or signature', async () => {
      const token = await signingService.sign({ sub: 'original' });
      const parts = token.split('.');
      const tamperedToken = `${parts[0]}.${parts[1]}.invalidSignatureBase64String`;

      await expect(
        signingService.verify(tamperedToken),
      ).rejects.toThrow(OAuthProtocolError);
    });

    it('EXPIRATION: should reject expired tokens', async () => {
      const expiredToken = await signingService.sign({ sub: 'test' }, { expiresIn: -60 });

      await expect(
        signingService.verify(expiredToken),
      ).rejects.toThrow(/invalid token/i);
    });
  });

  describe('Key Lifecycle Token Verification', () => {
    it('should verify previously issued tokens using a RETIRING key', async () => {
      const privKey = crypto.createPrivateKey(privKeyPem);
      const previousToken = await new SignJWT({ sub: 'user_from_previous_key' })
        .setProtectedHeader({ alg: 'RS256', kid: retiringKid })
        .setIssuedAt()
        .sign(privKey);

      const verified = await signingService.verify(previousToken);
      expect(verified.payload.sub).toBe('user_from_previous_key');
      expect(verified.header.kid).toBe(retiringKid);
    });

    it('should reject tokens signed with a RETIRED key', async () => {
      const privKey = crypto.createPrivateKey(privKeyPem);
      const retiredToken = await new SignJWT({ sub: 'user_retired_key' })
        .setProtectedHeader({ alg: 'RS256', kid: retiredKid })
        .setIssuedAt()
        .sign(privKey);

      await expect(
        signingService.verify(retiredToken),
      ).rejects.toThrow(/unknown, expired, or retired/i);
    });
  });
});

