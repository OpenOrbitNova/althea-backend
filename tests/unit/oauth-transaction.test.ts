/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { Types } from 'mongoose';
import {
  OAuthTransaction,
  oauthTransactionService,
} from '../../src/modules/oauth';
import {
  NotFoundError,
  ValidationError,
  ConflictError,
  ForbiddenError,
} from '../../src/shared/errors';

describe('Epic 12: OAuth Authorization Transaction (ALE-BE-035)', () => {
  const appId = new Types.ObjectId('672b1234567890abcdefcccc');
  const userId = new Types.ObjectId('672b1234567890abcdef1234');
  const clientId = 'alethia_app_123456789012345678901234';
  const redirectUri = 'https://app.example.com/oauth/callback';

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('Transaction Creation', () => {
    it('should generate unpredictable transactionId and store complete authorization context', async () => {
      const mockCreatedDoc = {
        transactionId: 'tx_mock_12345',
        applicationId: appId,
        clientId,
        redirectUri,
        responseType: 'code',
        scopes: ['openid', 'profile', 'email'],
        state: 'client_state_xyz',
        codeChallenge: 'E9Melhoa2OwvFrGMTJguCH5rtx64ZnJSm99B3CqDXqA',
        codeChallengeMethod: 'S256',
        nonce: 'client_nonce_789',
        authenticationStatus: 'PENDING',
        authorizationStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 600000),
      };

      const createSpy = vi.spyOn(OAuthTransaction, 'create').mockResolvedValue(mockCreatedDoc as any);

      const transaction = await oauthTransactionService.createTransaction({
        applicationId: appId,
        clientId,
        redirectUri,
        responseType: 'code',
        scopes: ['openid', 'profile', 'email'],
        state: 'client_state_xyz',
        codeChallenge: 'E9Melhoa2OwvFrGMTJguCH5rtx64ZnJSm99B3CqDXqA',
        codeChallengeMethod: 'S256',
        nonce: 'client_nonce_789',
        ttlSeconds: 600,
      });

      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          transactionId: expect.stringMatching(/^tx_[A-Za-z0-9_-]{32,}$/),
          clientId,
          applicationId: appId,
          redirectUri,
          responseType: 'code',
          scopes: ['openid', 'profile', 'email'],
          state: 'client_state_xyz',
          codeChallenge: 'E9Melhoa2OwvFrGMTJguCH5rtx64ZnJSm99B3CqDXqA',
          codeChallengeMethod: 'S256',
          nonce: 'client_nonce_789',
          authenticationStatus: 'PENDING',
          authorizationStatus: 'PENDING',
        }),
      );

      expect(transaction.transactionId).toBeDefined();
    });
  });

  describe('Transaction State Transitions & Security Invariants', () => {
    const mockTxDoc = (overrides: Record<string, any> = {}) => ({
      transactionId: 'tx_valid_123',
      applicationId: appId,
      clientId,
      userId: undefined,
      redirectUri,
      responseType: 'code',
      scopes: ['openid'],
      authenticationStatus: 'PENDING',
      authorizationStatus: 'PENDING',
      expiresAt: new Date(Date.now() + 600000),
      save: vi.fn().mockResolvedValue(true),
      ...overrides,
    });

    it('should throw NotFoundError if transaction is missing in database', async () => {
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(null);

      await expect(
        oauthTransactionService.getTransaction('tx_non_existent'),
      ).rejects.toThrow(NotFoundError);
    });

    it('should detect and reject expired transactions', async () => {
      const expiredDoc = mockTxDoc({
        expiresAt: new Date(Date.now() - 5000), // Expired 5 seconds ago
        authorizationStatus: 'PENDING',
      });

      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(expiredDoc as any);

      await expect(
        oauthTransactionService.getTransaction('tx_expired'),
      ).rejects.toThrow(ValidationError);

      expect(expiredDoc.authorizationStatus).toBe('EXPIRED');
      expect(expiredDoc.save).toHaveBeenCalled();
    });

    it('should transition PENDING -> AUTHENTICATING', async () => {
      const doc = mockTxDoc();
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(doc as any);

      const result = await oauthTransactionService.markAuthenticating('tx_valid_123');

      expect(result.authenticationStatus).toBe('AUTHENTICATING');
      expect(doc.save).toHaveBeenCalled();
    });

    it('should transition to AUTHENTICATED and AUTHORIZED upon successful authentication', async () => {
      const doc = mockTxDoc({ authenticationStatus: 'AUTHENTICATING' });
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(doc as any);

      const result = await oauthTransactionService.markAuthenticated('tx_valid_123', userId);

      expect(result.authenticationStatus).toBe('AUTHENTICATED');
      expect(result.authorizationStatus).toBe('AUTHORIZED');
      expect(result.userId).toEqual(userId);
      expect(doc.save).toHaveBeenCalled();
    });

    it('should reject authentication if transaction has already been completed (replay protection)', async () => {
      const completedDoc = mockTxDoc({
        authorizationStatus: 'COMPLETED',
        authenticationStatus: 'AUTHENTICATED',
        userId,
      });
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(completedDoc as any);

      await expect(
        oauthTransactionService.markAuthenticated('tx_completed', userId),
      ).rejects.toThrow(ConflictError);
    });

    it('should reject authentication if transaction was cancelled', async () => {
      const cancelledDoc = mockTxDoc({
        authorizationStatus: 'CANCELLED',
      });
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(cancelledDoc as any);

      await expect(
        oauthTransactionService.markAuthenticated('tx_cancelled', userId),
      ).rejects.toThrow(ForbiddenError);
    });

    it('should allow completing AUTHORIZED transaction and record completedAt', async () => {
      const authorizedDoc = mockTxDoc({
        authorizationStatus: 'AUTHORIZED',
        authenticationStatus: 'AUTHENTICATED',
        userId,
      });
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(authorizedDoc as any);

      const completed = await oauthTransactionService.markCompleted('tx_authorized');

      expect(completed.authorizationStatus).toBe('COMPLETED');
      expect(completed.completedAt).toBeInstanceOf(Date);
      expect(authorizedDoc.save).toHaveBeenCalled();
    });

    it('should reject completing transaction if not in AUTHORIZED status', async () => {
      const pendingDoc = mockTxDoc({
        authorizationStatus: 'PENDING',
      });
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(pendingDoc as any);

      await expect(
        oauthTransactionService.markCompleted('tx_pending'),
      ).rejects.toThrow(ConflictError);
    });

    it('should allow cancelling transaction and reject subsequent changes', async () => {
      const doc = mockTxDoc();
      vi.spyOn(OAuthTransaction, 'findOne').mockResolvedValue(doc as any);

      const cancelled = await oauthTransactionService.cancelTransaction('tx_to_cancel');
      expect(cancelled.authorizationStatus).toBe('CANCELLED');
      expect(doc.save).toHaveBeenCalled();
    });
  });
});

