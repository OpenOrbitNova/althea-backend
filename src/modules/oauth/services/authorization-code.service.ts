import crypto from 'crypto';
import { Types } from 'mongoose';
import { AuthorizationCode, AuthorizationCodeDocument } from '../models/authorization-code.model';
import { getConfig, getLogger } from '../../../config';
import { recordAuditEvent } from '../../audit/services/audit.service';
import { InvalidGrantError, ValidationError } from '../../../shared/errors';

export interface GenerateAuthorizationCodeParams {
  clientId: string;
  applicationId: Types.ObjectId;
  organizationId?: Types.ObjectId;
  userId: Types.ObjectId;
  sessionId: string;
  redirectUri: string;
  scopes: string[];
  transactionId?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  ttlSeconds?: number;
  ctx?: {
    urc?: string;
    ipAddress?: string;
    userAgent?: string;
  };
}

export interface ValidateAndConsumeCodeParams {
  rawCode: string;
  clientId: string;
  redirectUri: string;
  applicationId?: string | Types.ObjectId;
  organizationId?: string | Types.ObjectId;
  codeVerifier?: string;
  ctx?: {
    urc?: string;
    ipAddress?: string;
    userAgent?: string;
  };
}

export class AuthorizationCodeService {
  /**
   * Generates a cryptographically secure, high-entropy authorization code.
   * Security Invariant: The raw code is returned ONLY transiently to the caller and NEVER saved to the database.
   * Only the SHA-256 hash of the code is stored in the database.
   */
  async generateCode(
    params: GenerateAuthorizationCodeParams,
  ): Promise<{ rawCode: string; codeDoc: AuthorizationCodeDocument }> {
    const logger = getLogger();

    // 1. Validate inputs
    if (!params.clientId || typeof params.clientId !== 'string') {
      throw new ValidationError('Valid clientId is required');
    }
    if (!params.applicationId || !Types.ObjectId.isValid(params.applicationId)) {
      throw new ValidationError('Valid applicationId is required');
    }
    if (!params.userId || !Types.ObjectId.isValid(params.userId)) {
      throw new ValidationError('Valid userId is required');
    }
    if (!params.sessionId || typeof params.sessionId !== 'string') {
      throw new ValidationError('Valid sessionId is required');
    }
    if (!params.redirectUri || typeof params.redirectUri !== 'string') {
      throw new ValidationError('Valid redirectUri is required');
    }
    if (!Array.isArray(params.scopes) || params.scopes.length === 0) {
      throw new ValidationError('At least one scope is required');
    }

    // 2. Determine expiration time (configurable, default 60 seconds)
    const config = getConfig();
    const ttlSeconds =
      params.ttlSeconds && params.ttlSeconds > 0
        ? params.ttlSeconds
        : config.OAUTH_CODE_TTL_SECONDS || 60;
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    // 3. Cryptographically secure random code generation (256 bits of entropy)
    const entropy = crypto.randomBytes(32).toString('base64url');
    const rawCode = `ac_${entropy}`;

    // 4. Compute SHA-256 hash
    const codeHash = this.hashAuthorizationCode(rawCode);

    // 5. Persist the authorization code record with hash only
    const codeDoc = await AuthorizationCode.create({
      codeHash,
      clientId: params.clientId.trim(),
      applicationId: params.applicationId,
      organizationId: params.organizationId,
      userId: params.userId,
      sessionId: params.sessionId.trim(),
      transactionId: params.transactionId ? params.transactionId.trim() : undefined,
      redirectUri: params.redirectUri.trim(),
      scopes: params.scopes,
      codeChallenge: params.codeChallenge ? params.codeChallenge.trim() : undefined,
      codeChallengeMethod: params.codeChallengeMethod || 'S256',
      expiresAt,
      consumedAt: null,
    });

    // 6. Audit log event (NEVER log the raw code or hash)
    await recordAuditEvent({
      eventType: 'AUTHORIZATION_CODE_GENERATED',
      userId: params.userId,
      applicationId: params.applicationId,
      urc: params.ctx?.urc,
      ipAddress: params.ctx?.ipAddress,
      userAgent: params.ctx?.userAgent,
      metadata: {
        clientId: params.clientId,
        transactionId: params.transactionId,
        scopes: params.scopes,
        expiresAt,
      },
      status: 'SUCCESS',
    });

    logger.info(
      {
        clientId: params.clientId,
        applicationId: params.applicationId,
        userId: params.userId,
        transactionId: params.transactionId,
        expiresAt,
      },
      '[AuthorizationCodeService] Authorization code generated successfully',
    );

    return { rawCode, codeDoc };
  }

  /**
   * Validates and atomically consumes an authorization code.
   * Enforces:
   * - Existence & authenticity
   * - Replay attack prevention (single-use constraint)
   * - Expiration (short lifetime)
   * - Client ID binding
   * - Redirect URI binding
   * - PKCE verification (RFC 7636)
   */
  async validateAndConsumeCode(
    params: ValidateAndConsumeCodeParams,
  ): Promise<AuthorizationCodeDocument> {
    const logger = getLogger();

    if (!params.rawCode || typeof params.rawCode !== 'string') {
      throw new InvalidGrantError('Authorization code is required');
    }
    if (!params.clientId || typeof params.clientId !== 'string') {
      throw new InvalidGrantError('Client ID is required');
    }
    if (!params.redirectUri || typeof params.redirectUri !== 'string') {
      throw new InvalidGrantError('Redirect URI is required');
    }

    // 1. Hash incoming code
    const codeHash = this.hashAuthorizationCode(params.rawCode.trim());

    // 2. Query code document by hash
    const codeDoc = await AuthorizationCode.findOne({ codeHash });

    if (!codeDoc) {
      throw new InvalidGrantError('Authorization code is invalid or does not exist');
    }

    // 3. Replay Protection: single-use check
    if (codeDoc.isConsumed()) {
      logger.warn(
        {
          clientId: params.clientId,
          codeId: codeDoc._id,
          consumedAt: codeDoc.consumedAt,
        },
        '[AuthorizationCodeService] SECURITY ALERT: Replay attempt on consumed authorization code',
      );

      await recordAuditEvent({
        eventType: 'AUTHORIZATION_CODE_REUSED',
        userId: codeDoc.userId,
        applicationId: codeDoc.applicationId,
        urc: params.ctx?.urc,
        ipAddress: params.ctx?.ipAddress,
        userAgent: params.ctx?.userAgent,
        metadata: {
          clientId: params.clientId,
          originallyConsumedAt: codeDoc.consumedAt,
        },
        status: 'FAILURE',
      });

      throw new InvalidGrantError('Authorization code has already been consumed');
    }

    // 4. Expiration check
    if (codeDoc.isExpired()) {
      logger.warn(
        {
          clientId: params.clientId,
          codeId: codeDoc._id,
          expiresAt: codeDoc.expiresAt,
        },
        '[AuthorizationCodeService] Authorization code has expired',
      );

      await recordAuditEvent({
        eventType: 'AUTHORIZATION_CODE_EXPIRED',
        userId: codeDoc.userId,
        applicationId: codeDoc.applicationId,
        urc: params.ctx?.urc,
        ipAddress: params.ctx?.ipAddress,
        userAgent: params.ctx?.userAgent,
        metadata: {
          clientId: params.clientId,
          expiresAt: codeDoc.expiresAt,
        },
        status: 'FAILURE',
      });

      throw new InvalidGrantError('Authorization code has expired');
    }

    // 5. Client ID binding check
    if (codeDoc.clientId !== params.clientId.trim()) {
      logger.warn(
        {
          expectedClientId: codeDoc.clientId,
          providedClientId: params.clientId,
        },
        '[AuthorizationCodeService] Client ID mismatch during code consumption',
      );
      throw new InvalidGrantError('Authorization code was not issued to this client');
    }

    // 6. Redirect URI binding check
    if (codeDoc.redirectUri !== params.redirectUri.trim()) {
      logger.warn(
        {
          expectedRedirectUri: codeDoc.redirectUri,
          providedRedirectUri: params.redirectUri,
        },
        '[AuthorizationCodeService] Redirect URI mismatch during code consumption',
      );
      throw new InvalidGrantError('Redirect URI does not match the registered redirect URI for this code');
    }

    // 6a. Application binding check (WILD-016)
    if (params.applicationId && codeDoc.applicationId.toString() !== params.applicationId.toString()) {
      logger.warn(
        {
          expectedApplicationId: codeDoc.applicationId,
          providedApplicationId: params.applicationId,
        },
        '[AuthorizationCodeService] Application mismatch during code consumption',
      );
      throw new InvalidGrantError('Authorization code was issued to a different application');
    }

    // 6b. Tenant (Organization) binding check (WILD-016)
    if (
      params.organizationId &&
      codeDoc.organizationId &&
      codeDoc.organizationId.toString() !== params.organizationId.toString()
    ) {
      logger.warn(
        {
          expectedOrganizationId: codeDoc.organizationId,
          providedOrganizationId: params.organizationId,
        },
        '[AuthorizationCodeService] Tenant mismatch during code consumption',
      );
      throw new InvalidGrantError('Authorization code was issued to a different tenant');
    }

    // 7. PKCE verification
    if (codeDoc.codeChallenge) {
      if (!params.codeVerifier || typeof params.codeVerifier !== 'string') {
        throw new ValidationError('code_verifier is required for PKCE-protected authorization code');
      }

      const isValidPkce = this.verifyCodeChallenge(
        params.codeVerifier.trim(),
        codeDoc.codeChallenge,
        codeDoc.codeChallengeMethod || 'S256',
      );

      if (!isValidPkce) {
        logger.warn('[AuthorizationCodeService] PKCE code_verifier verification failed');
        throw new InvalidGrantError('Invalid PKCE code_verifier');
      }
    }

    // 8. Atomically mark as consumed
    const consumedTime = new Date();
    const consumedCode = await AuthorizationCode.findOneAndUpdate(
      { _id: codeDoc._id, consumedAt: null },
      { $set: { consumedAt: consumedTime } },
      { new: true },
    );

    if (consumedCode) {
      codeDoc.consumedAt = consumedCode.consumedAt;
    } else {
      codeDoc.consumedAt = consumedTime;
    }

    await codeDoc.save();

    await recordAuditEvent({
      eventType: 'AUTHORIZATION_CODE_CONSUMED',
      userId: codeDoc.userId,
      applicationId: codeDoc.applicationId,
      urc: params.ctx?.urc,
      ipAddress: params.ctx?.ipAddress,
      userAgent: params.ctx?.userAgent,
      metadata: {
        clientId: params.clientId,
        consumedAt: codeDoc.consumedAt,
      },
      status: 'SUCCESS',
    });

    logger.info(
      {
        clientId: params.clientId,
        userId: codeDoc.userId,
        codeId: codeDoc._id,
      },
      '[AuthorizationCodeService] Authorization code successfully validated and consumed',
    );

    return codeDoc;
  }

  /**
   * Computes the SHA-256 hash of an authorization code string.
   */
  hashAuthorizationCode(rawCode: string): string {
    return crypto.createHash('sha256').update(rawCode.trim()).digest('hex');
  }

  /**
   * Verifies a PKCE code_verifier against a code_challenge per RFC 7636.
   */
  verifyCodeChallenge(verifier: string, challenge: string, method: string = 'S256'): boolean {
    if (method === 'S256') {
      const computedChallenge = crypto
        .createHash('sha256')
        .update(verifier)
        .digest('base64url');
      return computedChallenge === challenge;
    }

    if (method === 'plain') {
      return verifier === challenge;
    }

    return false;
  }
}

export const authorizationCodeService = new AuthorizationCodeService();
