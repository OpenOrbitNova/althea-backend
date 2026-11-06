import crypto from 'crypto';
import { Types } from 'mongoose';
import {
  OAuthTransaction,
  OAuthTransactionDocument,
  CodeChallengeMethod,
} from '../models';
import {
  NotFoundError,
  ValidationError,
  ConflictError,
  ForbiddenError,
} from '../../../shared/errors';
import { getLogger } from '../../../config';

export interface CreateOAuthTransactionParams {
  applicationId: Types.ObjectId;
  organizationId?: Types.ObjectId;
  clientId: string;
  redirectUri: string;
  responseType: string;
  scopes: string[];
  state?: string;
  codeChallenge?: string;
  codeChallengeMethod?: CodeChallengeMethod;
  nonce?: string;
  ttlSeconds?: number;
}

export class OAuthTransactionService {
  /**
   * Generates a cryptographically secure, unpredictable, short-lived OAuth authorization transaction.
   */
  async createTransaction(
    params: CreateOAuthTransactionParams,
  ): Promise<OAuthTransactionDocument> {
    const logger = getLogger();

    // Generate high-entropy 256-bit unguessable transaction identifier
    const randomBytes = crypto.randomBytes(32).toString('base64url');
    const transactionId = `tx_${randomBytes}`;

    const ttlMs = (params.ttlSeconds || 600) * 1000; // Default 10 minutes (600s)
    const expiresAt = new Date(Date.now() + ttlMs);

    const transaction = await OAuthTransaction.create({
      transactionId,
      clientId: params.clientId.trim(),
      applicationId: params.applicationId,
      organizationId: params.organizationId,
      redirectUri: params.redirectUri.trim(),
      responseType: params.responseType.trim(),
      scopes: params.scopes,
      state: params.state ? params.state.trim() : undefined,
      codeChallenge: params.codeChallenge ? params.codeChallenge.trim() : undefined,
      codeChallengeMethod: params.codeChallengeMethod,
      nonce: params.nonce ? params.nonce.trim() : undefined,
      authenticationStatus: 'PENDING',
      authorizationStatus: 'PENDING',
      expiresAt,
    });

    logger.info(
      {
        transactionId: transaction.transactionId,
        applicationId: transaction.applicationId,
        clientId: transaction.clientId,
      },
      '[OAuthTransactionService] OAuth authorization transaction created',
    );

    return transaction;
  }

  /**
   * Retrieves an OAuth authorization transaction by transactionId, enforcing expiration and valid state.
   */
  async getTransaction(transactionId: string): Promise<OAuthTransactionDocument> {
    if (!transactionId || typeof transactionId !== 'string') {
      throw new ValidationError('Valid transactionId is required');
    }

    const transaction = await OAuthTransaction.findOne({
      transactionId: transactionId.trim(),
    });

    if (!transaction) {
      throw new NotFoundError('OAuth authorization transaction not found');
    }

    // Check expiration
    if (Date.now() > transaction.expiresAt.getTime()) {
      if (transaction.authorizationStatus !== 'EXPIRED') {
        transaction.authorizationStatus = 'EXPIRED';
        await transaction.save();
      }
      throw new ValidationError('OAuth authorization transaction has expired');
    }

    return transaction;
  }

  /**
   * Updates transaction authentication status to AUTHENTICATING.
   */
  async markAuthenticating(transactionId: string): Promise<OAuthTransactionDocument> {
    const transaction = await this.getTransaction(transactionId);

    if (transaction.authorizationStatus === 'CANCELLED') {
      throw new ForbiddenError('Cannot continue cancelled authorization transaction');
    }

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Cannot modify already completed authorization transaction');
    }

    transaction.authenticationStatus = 'AUTHENTICATING';
    await transaction.save();
    return transaction;
  }

  /**
   * Associates an authenticated user with the transaction and marks it AUTHORIZED.
   * Security Invariant: The backend must control this transition; frontend cannot self-authorize.
   */
  async markAuthenticated(
    transactionId: string,
    userId: Types.ObjectId,
  ): Promise<OAuthTransactionDocument> {
    const transaction = await this.getTransaction(transactionId);

    if (transaction.authorizationStatus === 'CANCELLED') {
      throw new ForbiddenError('Cannot authenticate cancelled authorization transaction');
    }

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Cannot re-authenticate completed authorization transaction');
    }

    if (!userId || !Types.ObjectId.isValid(userId)) {
      throw new ValidationError('Valid userId is required to authenticate transaction');
    }

    transaction.userId = userId;
    transaction.authenticationStatus = 'AUTHENTICATED';
    transaction.authorizationStatus = 'AUTHORIZED';

    await transaction.save();

    getLogger().info(
      {
        transactionId: transaction.transactionId,
        userId: transaction.userId,
        applicationId: transaction.applicationId,
      },
      '[OAuthTransactionService] OAuth transaction marked authenticated and authorized',
    );

    return transaction;
  }

  /**
   * Completes an authorized transaction (single-use enforcement against replay attacks).
   */
  async markCompleted(transactionId: string): Promise<OAuthTransactionDocument> {
    const transaction = await this.getTransaction(transactionId);

    if (transaction.authorizationStatus !== 'AUTHORIZED') {
      throw new ConflictError(
        `Cannot complete transaction with status '${transaction.authorizationStatus}'. Must be 'AUTHORIZED'.`,
      );
    }

    if (!transaction.userId) {
      throw new ConflictError('Cannot complete transaction without authenticated user');
    }

    transaction.authorizationStatus = 'COMPLETED';
    transaction.completedAt = new Date();

    await transaction.save();
    return transaction;
  }

  /**
   * Cancels an authorization transaction.
   */
  async cancelTransaction(transactionId: string): Promise<OAuthTransactionDocument> {
    const transaction = await this.getTransaction(transactionId);

    if (transaction.authorizationStatus === 'COMPLETED') {
      throw new ConflictError('Cannot cancel already completed authorization transaction');
    }

    transaction.authorizationStatus = 'CANCELLED';
    await transaction.save();

    getLogger().info(
      { transactionId: transaction.transactionId },
      '[OAuthTransactionService] OAuth transaction cancelled',
    );

    return transaction;
  }
}

export const oauthTransactionService = new OAuthTransactionService();

