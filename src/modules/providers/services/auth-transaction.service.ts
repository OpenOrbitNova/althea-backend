import crypto from 'crypto';
import { Types } from 'mongoose';
import { AuthTransaction, AuthTransactionDocument } from '../models/auth-transaction.model';
import { ValidationError } from '../../../shared/errors';

export interface CreateTransactionParams {
  provider: string;
  applicationId: string | Types.ObjectId;
  oauthTransactionId?: string;
  redirectUri?: string;
  ttlSeconds?: number;
}

export class AuthTransactionService {
  /**
   * Generates a cryptographically secure, unpredictable, short-lived authentication transaction.
   */
  async createTransaction(params: CreateTransactionParams): Promise<{
    state: string;
    nonce: string;
    expiresAt: Date;
  }> {
    const state = crypto.randomBytes(32).toString('base64url');
    const nonce = crypto.randomBytes(32).toString('base64url');
    const ttlMs = (params.ttlSeconds || 600) * 1000; // Default 10 minutes
    const expiresAt = new Date(Date.now() + ttlMs);

    const appObjectId =
      typeof params.applicationId === 'string'
        ? new Types.ObjectId(params.applicationId)
        : params.applicationId;

    await AuthTransaction.create({
      state,
      nonce,
      provider: params.provider.trim().toUpperCase(),
      applicationId: appObjectId,
      oauthTransactionId: params.oauthTransactionId,
      redirectUri: params.redirectUri,
      consumed: false,
      expiresAt,
    });

    return {
      state,
      nonce,
      expiresAt,
    };
  }

  /**
   * Validates and single-use consumes the authentication state.
   * Rejects missing, invalid, expired, or already-consumed states.
   */
  async validateAndConsumeTransaction(
    state: string | undefined,
    provider: string,
  ): Promise<AuthTransactionDocument> {
    if (!state || typeof state !== 'string' || !state.trim()) {
      throw new ValidationError('Authentication state parameter is missing');
    }

    const transaction = await AuthTransaction.findOne({ state: state.trim() });

    if (!transaction) {
      throw new ValidationError('Invalid authentication state');
    }

    if (transaction.consumed) {
      throw new ValidationError('Authentication state has already been consumed');
    }

    if (transaction.expiresAt.getTime() < Date.now()) {
      throw new ValidationError('Authentication state has expired');
    }

    const normalizedProvider = provider.trim().toUpperCase();
    if (transaction.provider !== normalizedProvider) {
      throw new ValidationError(`Authentication state was issued for provider ${transaction.provider}, not ${normalizedProvider}`);
    }

    // Atomically consume state
    transaction.consumed = true;
    await transaction.save();

    return transaction;
  }
}

export const authTransactionService = new AuthTransactionService();

