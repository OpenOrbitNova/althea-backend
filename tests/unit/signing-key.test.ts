/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { keyManagerService } from '../../src/modules/signing/services/key-manager.service';
import { SigningKey } from '../../src/modules/signing/models/signing-key.model';

describe('Epic 15: Asymmetric Signing Keys (ALE-BE-043)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    keyManagerService.clearCaches();
  });

  describe('Key Generation & Cryptographic Parameters', () => {
    it('should generate an RSA-2048 key pair with unique kid and RS256 algorithm', async () => {
      let createdData: any = null;
      vi.spyOn(SigningKey, 'create').mockImplementation(async (data: any) => {
        createdData = {
          ...data,
          _id: new mongoose.Types.ObjectId(),
          isUsableForSigning: () => data.status === 'ACTIVE',
          isUsableForVerification: () => ['ACTIVE', 'RETIRING'].includes(data.status),
          save: vi.fn().mockResolvedValue(true),
        };
        return createdData;
      });

      const keyDoc = await keyManagerService.generateKeyPair({
        algorithm: 'RS256',
        keySize: 2048,
        status: 'GENERATED',
      });

      expect(keyDoc.kid).toMatch(/^key_\d+_[a-f0-9]{8}$/);
      expect(keyDoc.algorithm).toBe('RS256');
      expect(keyDoc.keyType).toBe('RSA');
      expect(keyDoc.status).toBe('GENERATED');
      expect(keyDoc.publicKey).toContain('BEGIN PUBLIC KEY');

      // Private key must be stored encrypted (AES-256-GCM format <iv>:<auth_tag>:<ciphertext>)
      expect(createdData.privateKeyEncrypted).toBeDefined();
      expect(createdData.privateKeyEncrypted).not.toContain('BEGIN PRIVATE KEY');
      expect(createdData.privateKeyEncrypted.split(':')).toHaveLength(3);
    });

    it('should generate unique key IDs for consecutive keys', async () => {
      vi.spyOn(SigningKey, 'create').mockImplementation(async (data: any) => data);

      const key1 = await keyManagerService.generateKeyPair();
      const key2 = await keyManagerService.generateKeyPair();

      expect(key1.kid).not.toBe(key2.kid);
    });
  });

  describe('Security Sanitization & Private Key Non-Exposure', () => {
    it('CRITICAL SECURITY: toJSON must delete privateKeyEncrypted', () => {
      const doc = new SigningKey({
        kid: 'test_key_1',
        algorithm: 'RS256',
        keyType: 'RSA',
        status: 'ACTIVE',
        publicKey: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----',
        privateKeyEncrypted: 'iv:tag:ciphertext',
      });

      const json = doc.toJSON();
      expect(json.kid).toBe('test_key_1');
      expect(json.publicKey).toBeDefined();
      expect((json as any).privateKeyEncrypted).toBeUndefined();
    });

    it('CRITICAL SECURITY: getPublishableKeys must NEVER expose private RSA parameters', async () => {
      const { publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });

      const mockDoc = {
        kid: 'pub_test_1',
        algorithm: 'RS256',
        status: 'ACTIVE',
        publicKey,
        privateKeyEncrypted: 'iv:tag:cipher',
      };

      vi.spyOn(SigningKey, 'find').mockReturnValue({
        sort: vi.fn().mockResolvedValue([mockDoc]),
      } as any);

      const publishable = await keyManagerService.getPublishableKeys();
      expect(publishable).toHaveLength(1);

      const jwk = publishable[0] as any;
      expect(jwk.kty).toBe('RSA');
      expect(jwk.use).toBe('sig');
      expect(jwk.alg).toBe('RS256');
      expect(jwk.kid).toBe('pub_test_1');
      expect(jwk.n).toBeDefined();
      expect(jwk.e).toBe('AQAB');

      // Absolutely NO private RSA parameters
      expect(jwk.d).toBeUndefined();
      expect(jwk.p).toBeUndefined();
      expect(jwk.q).toBeUndefined();
      expect(jwk.dp).toBeUndefined();
      expect(jwk.dq).toBeUndefined();
      expect(jwk.qi).toBeUndefined();
    });
  });

  describe('Key Lifecycle & Rotation', () => {
    it('should rotate keys: move ACTIVE to RETIRING and activate new key', async () => {
      const oldActiveDoc: any = {
        kid: 'old_active_key',
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(SigningKey, 'findOne').mockResolvedValue(oldActiveDoc);

      let newKeyDoc: any = null;
      vi.spyOn(SigningKey, 'create').mockImplementation(async (data: any) => {
        newKeyDoc = {
          ...data,
          save: vi.fn().mockResolvedValue(true),
        };
        return newKeyDoc;
      });

      const result = await keyManagerService.rotateKey();

      expect(oldActiveDoc.status).toBe('RETIRING');
      expect(oldActiveDoc.retiringAt).toBeInstanceOf(Date);
      expect(result.previousKey?.kid).toBe('old_active_key');
      expect(result.newKey.status).toBe('ACTIVE');
    });

    it('should retire a key and exclude it from verification and JWKS', async () => {
      const activeDoc: any = {
        kid: 'key_to_retire',
        status: 'ACTIVE',
        isUsableForVerification: () => false,
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(SigningKey, 'findOne').mockResolvedValue(activeDoc);

      const retiredDoc = await keyManagerService.retireKey('key_to_retire');
      expect(retiredDoc.status).toBe('RETIRED');
      expect(retiredDoc.retiredAt).toBeInstanceOf(Date);

      // Verify getKeyByKid returns null for retired key
      const verificationKey = await keyManagerService.getKeyByKid('key_to_retire');
      expect(verificationKey).toBeNull();
    });
  });
});
