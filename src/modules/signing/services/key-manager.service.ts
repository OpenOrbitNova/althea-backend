import crypto from 'crypto';
import { SigningKey, SigningKeyDocument } from '../models/signing-key.model';
import { KeyAlgorithm, KeyStatus, PublicJWK } from '../types/signing.types';
import { encrypt, decrypt } from '../../../infrastructure/crypto/encryption';
import { getLogger } from '../../../config';
import { InternalServerError, NotFoundError } from '../../../shared/errors';

export interface ActiveKeyContext {
  kid: string;
  algorithm: KeyAlgorithm;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  keyDoc: SigningKeyDocument;
}

export interface VerificationKeyContext {
  kid: string;
  algorithm: KeyAlgorithm;
  publicKey: crypto.KeyObject;
  status: KeyStatus;
}

export class KeyManagerService {
  private activeKeyCache: ActiveKeyContext | null = null;
  private verificationKeyCache: Map<string, VerificationKeyContext> = new Map();

  /**
   * Generates a new cryptographically secure RSA-2048 key pair.
   * Private key is stored encrypted using AES-256-GCM.
   */
  async generateKeyPair(options?: {
    kid?: string;
    algorithm?: KeyAlgorithm;
    keySize?: number;
    status?: KeyStatus;
  }): Promise<SigningKeyDocument> {
    const logger = getLogger();
    const algorithm: KeyAlgorithm = options?.algorithm || 'RS256';
    const keySize = options?.keySize || 2048;
    const status: KeyStatus = options?.status || 'GENERATED';

    const kid =
      options?.kid ||
      `key_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;

    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: keySize,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem',
        },
      });

      // Encrypt private key using internal master encryption key (AES-256-GCM)
      const privateKeyEncrypted = encrypt(privateKey);

      const now = new Date();
      const doc = await SigningKey.create({
        kid,
        algorithm,
        keyType: 'RSA',
        status,
        publicKey,
        privateKeyEncrypted,
        createdAt: now,
        activatedAt: status === 'ACTIVE' ? now : undefined,
      });

      logger.info(
        { kid, algorithm, status },
        '[KeyManager] Generated new asymmetric signing key pair',
      );

      return doc;
    } catch (error) {
      logger.error({ err: error, kid }, '[KeyManager] Failed to generate RSA key pair');
      throw new InternalServerError('Failed to generate cryptographic signing key');
    }
  }

  /**
   * Retrieves the currently ACTIVE signing key context.
   * Auto-bootstraps an active key if none exists.
   */
  async getActiveKey(): Promise<ActiveKeyContext> {
    if (this.activeKeyCache && this.activeKeyCache.keyDoc.status === 'ACTIVE') {
      return this.activeKeyCache;
    }

    // Query active key from database with encrypted private key selected
    let keyDoc: SigningKeyDocument | null = await SigningKey.findOne({ status: 'ACTIVE' })
      .select('+privateKeyEncrypted')
      .sort({ activatedAt: -1, createdAt: -1 });

    if (!keyDoc) {
      // Auto-bootstrap an active key if none found
      const logger = getLogger();
      logger.info('[KeyManager] No active signing key found. Bootstrapping initial active key...');
      const created = await this.generateKeyPair({ status: 'ACTIVE' });
      // Re-fetch with select('+privateKeyEncrypted') to ensure loaded
      keyDoc = (await SigningKey.findById(created._id).select('+privateKeyEncrypted')) as SigningKeyDocument | null;
    }

    if (!keyDoc || !keyDoc.privateKeyEncrypted) {
      throw new InternalServerError('Active signing key private material could not be resolved');
    }

    try {
      const privateKeyPem = decrypt(keyDoc.privateKeyEncrypted);
      const privateKey = crypto.createPrivateKey(privateKeyPem);
      const publicKey = crypto.createPublicKey(keyDoc.publicKey);

      this.activeKeyCache = {
        kid: keyDoc.kid,
        algorithm: keyDoc.algorithm,
        privateKey,
        publicKey,
        keyDoc,
      };

      // Also cache for verification
      this.verificationKeyCache.set(keyDoc.kid, {
        kid: keyDoc.kid,
        algorithm: keyDoc.algorithm,
        publicKey,
        status: keyDoc.status,
      });

      return this.activeKeyCache;
    } catch (error) {
      getLogger().error({ err: error }, '[KeyManager] Failed to load active private signing key');
      throw new InternalServerError('Failed to load active private signing key: secure access failure');
    }
  }

  /**
   * Retrieves a verification key by kid for token validation.
   * Keys with status 'ACTIVE' and 'RETIRING' can be used.
   * Keys with status 'RETIRED' or unknown kid return null.
   */
  async getKeyByKid(kid: string): Promise<VerificationKeyContext | null> {
    if (!kid || typeof kid !== 'string') return null;

    const cached = this.verificationKeyCache.get(kid);
    if (cached) {
      if (cached.status === 'RETIRED') {
        return null;
      }
      return cached;
    }

    const keyDoc = await SigningKey.findOne({ kid });
    if (!keyDoc) {
      return null;
    }

    if (!keyDoc.isUsableForVerification()) {
      return null;
    }

    try {
      const publicKey = crypto.createPublicKey(keyDoc.publicKey);
      const context: VerificationKeyContext = {
        kid: keyDoc.kid,
        algorithm: keyDoc.algorithm,
        publicKey,
        status: keyDoc.status,
      };

      this.verificationKeyCache.set(keyDoc.kid, context);
      return context;
    } catch {
      return null;
    }
  }

  /**
   * Retrieves public JWKs for all publishable keys ('ACTIVE' and 'RETIRING').
   * Used by the JWKS endpoint (ALE-BE-044).
   * NEVER returns private key material.
   */
  async getPublishableKeys(): Promise<PublicJWK[]> {
    let keys = await SigningKey.find({
      status: { $in: ['ACTIVE', 'RETIRING'] },
    }).sort({ createdAt: -1 });

    if (keys.length === 0) {
      // Trigger getActiveKey to bootstrap if DB has no keys yet
      await this.getActiveKey();
      keys = await SigningKey.find({
        status: { $in: ['ACTIVE', 'RETIRING'] },
      }).sort({ createdAt: -1 });
    }

    const publicJwks: PublicJWK[] = [];

    for (const key of keys) {
      try {
        const pubKeyObj = crypto.createPublicKey(key.publicKey);
        const jwk = pubKeyObj.export({ format: 'jwk' });

        if (jwk.kty === 'RSA' && jwk.n && jwk.e) {
          publicJwks.push({
            kty: 'RSA',
            use: 'sig',
            alg: key.algorithm,
            kid: key.kid,
            n: jwk.n,
            e: jwk.e,
          });
        }
      } catch (err) {
        getLogger().warn({ err, kid: key.kid }, '[KeyManager] Failed to export public JWK for key');
      }
    }

    return publicJwks;
  }

  /**
   * Rotates signing keys:
   * Moves existing ACTIVE key to RETIRING.
   * Generates and activates a new ACTIVE key.
   */
  async rotateKey(): Promise<{ previousKey: SigningKeyDocument | null; newKey: SigningKeyDocument }> {
    const logger = getLogger();
    const now = new Date();

    // Mark current active keys as RETIRING
    const activeDoc = await SigningKey.findOne({ status: 'ACTIVE' });
    let previousKey: SigningKeyDocument | null = null;

    if (activeDoc) {
      activeDoc.status = 'RETIRING';
      activeDoc.retiringAt = now;
      await activeDoc.save();
      previousKey = activeDoc;
    }

    // Generate and immediately activate new key
    const newKey = await this.generateKeyPair({ status: 'ACTIVE' });

    // Clear memory caches
    this.clearCaches();

    logger.info(
      {
        previousKid: previousKey?.kid,
        newKid: newKey.kid,
      },
      '[KeyManager] Key rotation completed successfully',
    );

    return { previousKey, newKey };
  }

  /**
   * Retires a key by kid.
   * A retired key can no longer be used for signing or verification,
   * and is excluded from JWKS exposure.
   */
  async retireKey(kid: string): Promise<SigningKeyDocument> {
    const keyDoc = await SigningKey.findOne({ kid });
    if (!keyDoc) {
      throw new NotFoundError(`Signing key with kid '${kid}' not found`);
    }

    keyDoc.status = 'RETIRED';
    keyDoc.retiredAt = new Date();
    await keyDoc.save();

    this.clearCaches();

    getLogger().info({ kid }, '[KeyManager] Key retired successfully');
    return keyDoc;
  }

  /**
   * Clears internal memory caches.
   */
  clearCaches(): void {
    this.activeKeyCache = null;
    this.verificationKeyCache.clear();
  }
}

export const keyManagerService = new KeyManagerService();
