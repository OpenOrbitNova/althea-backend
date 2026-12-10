/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import mongoose, { Types } from 'mongoose';
import { authorizationCodeService } from '../../src/modules/oauth/services/authorization-code.service';
import { AuthorizationCode } from '../../src/modules/oauth/models/authorization-code.model';
import { AuditLog } from '../../src/modules/audit/models';
import { InvalidGrantError, ValidationError } from '../../src/shared/errors';

describe('Epic 13: Authorization Code Lifecycle (ALE-BE-037)', () => {
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_123456789012345678901234';
  const sessionId = 'ses_active_user_123456';
  const transactionId = 'tx_auth_12345';
  const redirectUri = 'https://client.example.com/oauth/callback';
  const scopes = ['openid', 'profile', 'email'];

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
    vi.spyOn(AuthorizationCode, 'findOneAndUpdate').mockImplementation(((filter: any, update: any) => {
      return Promise.resolve({
        consumedAt: update?.$set?.consumedAt || new Date(),
      });
    }) as any);
  });

  describe('Code Generation & Cryptographic Entropy', () => {
    it('should generate high-entropy, unpredictable authorization codes with ac_ prefix', async () => {
      let createdDoc: any = null;
      vi.spyOn(AuthorizationCode, 'create').mockImplementation(async (data: any) => {
        createdDoc = {
          ...data,
          _id: new Types.ObjectId(),
          createdAt: new Date(),
          updatedAt: new Date(),
          isExpired: () => false,
          isConsumed: () => false,
          save: vi.fn().mockResolvedValue(true),
        };
        return createdDoc;
      });

      const result = await authorizationCodeService.generateCode({
        clientId,
        applicationId: appId,
        userId,
        sessionId,
        redirectUri,
        scopes,
        transactionId,
      });

      expect(result.rawCode).toBeDefined();
      expect(result.rawCode).toMatch(/^ac_[A-Za-z0-9_-]{43}$/);
      expect(result.rawCode.length).toBeGreaterThanOrEqual(45);

      // SECURITY INVARIANT: Raw code must NOT be stored in the database document
      expect((createdDoc as any).rawCode).toBeUndefined();
      expect((createdDoc as any).code).toBeUndefined();

      // Only the SHA-256 hash must be stored
      const expectedHash = crypto.createHash('sha256').update(result.rawCode).digest('hex');
      expect(createdDoc.codeHash).toBe(expectedHash);
    });

    it('should generate 100 consecutive codes with 100% uniqueness (no collisions)', async () => {
      vi.spyOn(AuthorizationCode, 'create').mockResolvedValue({} as any);

      const generatedCodes = new Set<string>();
      for (let i = 0; i < 100; i++) {
        const { rawCode } = await authorizationCodeService.generateCode({
          clientId,
          applicationId: appId,
          userId,
          sessionId,
          redirectUri,
          scopes,
        });
        generatedCodes.add(rawCode);
      }

      expect(generatedCodes.size).toBe(100);
    });

    it('should associate all required security context fields', async () => {
      let savedData: any = null;
      vi.spyOn(AuthorizationCode, 'create').mockImplementation(async (data: any) => {
        savedData = data;
        return { ...data, isExpired: () => false, isConsumed: () => false, save: vi.fn() };
      });

      const expiresBefore = Date.now() + 60 * 1000;
      await authorizationCodeService.generateCode({
        clientId,
        applicationId: appId,
        userId,
        sessionId,
        redirectUri,
        scopes,
        transactionId,
        codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
        codeChallengeMethod: 'S256',
        ttlSeconds: 60,
      });

      expect(savedData.clientId).toBe(clientId);
      expect(savedData.applicationId).toBe(appId);
      expect(savedData.userId).toBe(userId);
      expect(savedData.sessionId).toBe(sessionId);
      expect(savedData.transactionId).toBe(transactionId);
      expect(savedData.redirectUri).toBe(redirectUri);
      expect(savedData.scopes).toEqual(scopes);
      expect(savedData.codeChallenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
      expect(savedData.codeChallengeMethod).toBe('S256');
      expect(savedData.consumedAt).toBeNull();
      expect(savedData.expiresAt.getTime()).toBeGreaterThanOrEqual(expiresBefore - 2000);
    });

    it('should reject generation when required parameters are missing', async () => {
      await expect(
        authorizationCodeService.generateCode({
          clientId: '',
          applicationId: appId,
          userId,
          sessionId,
          redirectUri,
          scopes,
        }),
      ).rejects.toThrow(ValidationError);

      await expect(
        authorizationCodeService.generateCode({
          clientId,
          applicationId: appId,
          userId,
          sessionId,
          redirectUri,
          scopes: [],
        }),
      ).rejects.toThrow(ValidationError);
    });
  });

  describe('Validation, Consumption & Security Invariants', () => {
    const rawCode = 'ac_test_random_code_1234567890abcdefghijklmnopqrstuvwxyz';
    const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');

    const createMockCodeDoc = (overrides: Record<string, any> = {}) => ({
      _id: new Types.ObjectId(),
      codeHash,
      clientId,
      applicationId: appId,
      userId,
      sessionId,
      redirectUri,
      scopes,
      expiresAt: new Date(Date.now() + 60000),
      consumedAt: null,
      isExpired: () => false,
      isConsumed: () => false,
      save: vi.fn().mockResolvedValue(true),
      ...overrides,
    });

    it('should successfully validate, atomically consume, and return code document on first use', async () => {
      const mockDoc = createMockCodeDoc();
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      const consumed = await authorizationCodeService.validateAndConsumeCode({
        rawCode,
        clientId,
        redirectUri,
      });

      expect(consumed.consumedAt).toBeInstanceOf(Date);
      expect(mockDoc.save).toHaveBeenCalled();
    });

    it('CRITICAL SECURITY: should detect replay attack and reject already consumed code', async () => {
      const alreadyConsumedDoc = createMockCodeDoc({
        consumedAt: new Date(Date.now() - 5000),
        isConsumed: () => true,
      });
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(alreadyConsumedDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
        }),
      ).rejects.toThrow(InvalidGrantError);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
        }),
      ).rejects.toThrow(/already been consumed/i);

      // Verify security audit log was emitted for replay attempt
      expect(AuditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'AUTHORIZATION_CODE_REUSED',
          status: 'FAILURE',
        }),
      );
    });

    it('should reject expired authorization code with InvalidGrantError', async () => {
      const expiredDoc = createMockCodeDoc({
        expiresAt: new Date(Date.now() - 10000), // 10s in past
        isExpired: () => true,
      });
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(expiredDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
        }),
      ).rejects.toThrow(InvalidGrantError);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
        }),
      ).rejects.toThrow(/expired/i);

      expect(AuditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: 'AUTHORIZATION_CODE_EXPIRED',
          status: 'FAILURE',
        }),
      );
    });

    it('should reject code when exchanged by a different client ID (client binding)', async () => {
      const mockDoc = createMockCodeDoc();
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId: 'alethia_app_attacker_client_id_9999',
          redirectUri,
        }),
      ).rejects.toThrow(InvalidGrantError);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId: 'alethia_app_attacker_client_id_9999',
          redirectUri,
        }),
      ).rejects.toThrow(/not issued to this client/i);
    });

    it('should reject code when redirectUri does not match the originally authorized URI (redirect binding)', async () => {
      const mockDoc = createMockCodeDoc();
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri: 'https://attacker.evil.com/callback',
        }),
      ).rejects.toThrow(InvalidGrantError);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri: 'https://attacker.evil.com/callback',
        }),
      ).rejects.toThrow(/does not match/i);
    });

    it('should reject nonexistent authorization code with InvalidGrantError', async () => {
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(null);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode: 'ac_non_existent_code_123',
          clientId,
          redirectUri,
        }),
      ).rejects.toThrow(InvalidGrantError);
    });
  });

  describe('PKCE RFC 7636 Verification', () => {
    const codeVerifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    // SHA256 of codeVerifier in base64url:
    const expectedChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier)
      .digest('base64url');

    const rawCode = 'ac_pkce_test_code_1234567890';
    const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');

    const createPkceDoc = (challengeMethod = 'S256') => ({
      _id: new Types.ObjectId(),
      codeHash,
      clientId,
      applicationId: appId,
      userId,
      sessionId,
      redirectUri,
      scopes,
      codeChallenge: expectedChallenge,
      codeChallengeMethod: challengeMethod,
      expiresAt: new Date(Date.now() + 60000),
      consumedAt: null,
      isExpired: () => false,
      isConsumed: () => false,
      save: vi.fn().mockResolvedValue(true),
    });

    it('should successfully verify valid S256 PKCE code_verifier and consume code', async () => {
      const mockDoc = createPkceDoc('S256');
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      const consumed = await authorizationCodeService.validateAndConsumeCode({
        rawCode,
        clientId,
        redirectUri,
        codeVerifier,
      });

      expect(consumed.consumedAt).toBeInstanceOf(Date);
      expect(mockDoc.save).toHaveBeenCalled();
    });

    it('should reject when code_verifier is missing for PKCE-protected code', async () => {
      const mockDoc = createPkceDoc('S256');
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
          // codeVerifier omitted
        }),
      ).rejects.toThrow(ValidationError);
    });

    it('should reject invalid PKCE code_verifier with InvalidGrantError', async () => {
      const mockDoc = createPkceDoc('S256');
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(mockDoc as any);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
          codeVerifier: 'wrong_invalid_code_verifier_1234567890',
        }),
      ).rejects.toThrow(InvalidGrantError);

      await expect(
        authorizationCodeService.validateAndConsumeCode({
          rawCode,
          clientId,
          redirectUri,
          codeVerifier: 'wrong_invalid_code_verifier_1234567890',
        }),
      ).rejects.toThrow(/invalid pkce code_verifier/i);
    });

    it('should successfully verify plain PKCE challenge when configured', async () => {
      const plainVerifier = 'plain_simple_verifier_12345';
      const plainDoc = {
        ...createPkceDoc('plain'),
        codeChallenge: plainVerifier,
      };
      vi.spyOn(AuthorizationCode, 'findOne').mockResolvedValue(plainDoc as any);

      const consumed = await authorizationCodeService.validateAndConsumeCode({
        rawCode,
        clientId,
        redirectUri,
        codeVerifier: plainVerifier,
      });

      expect(consumed.consumedAt).toBeInstanceOf(Date);
    });
  });
});
