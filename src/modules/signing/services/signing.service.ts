import { SignJWT, jwtVerify, decodeProtectedHeader, JWTPayload, ProtectedHeaderParameters } from 'jose';
import { keyManagerService, KeyManagerService } from './key-manager.service';
import { SignOptions, VerifyOptions, PublicJWK } from '../types/signing.types';
import { OAuthProtocolError } from '../../oauth/errors/oauth-protocol.error';
import { getLogger } from '../../../config';

export class SigningService {
  constructor(private readonly keyManager: KeyManagerService = keyManagerService) {}

  /**
   * ALE-BE-043: Signs a JWT payload using Alethia's currently ACTIVE asymmetric private key.
   * Injects RS256 algorithm and the active key's unique kid into the protected header.
   */
  async sign(
    payload: Record<string, unknown>,
    options?: SignOptions,
  ): Promise<string> {
    const activeKey = await this.keyManager.getActiveKey();

    const builder = new SignJWT(payload)
      .setProtectedHeader({
        alg: activeKey.algorithm,
        typ: options?.typ || 'JWT',
        kid: activeKey.kid,
      })
      .setIssuedAt();

    if (options?.issuer) {
      builder.setIssuer(options.issuer);
    }
    if (options?.subject) {
      builder.setSubject(options.subject);
    }
    if (options?.audience) {
      builder.setAudience(options.audience);
    }
    if (options?.expiresIn) {
      builder.setExpirationTime(Math.floor(Date.now() / 1000) + options.expiresIn);
    }

    return await builder.sign(activeKey.privateKey);
  }

  /**
   * ALE-BE-043: Verifies a JWT signature using the public key identified by the token's kid.
   *
   * Hardened Security Checks:
   * 1. Algorithm Confusion Defense: Strictly enforces allowed algorithms (RS256). Rejects HS256/none.
   * 2. Key Confusion Defense: Resolves the key strictly through Alethia's trusted key infrastructure.
   * 3. Key Lifecycle Defense: Verifies that the key is ACTIVE or RETIRING (not RETIRED).
   */
  async verify(
    jwt: string,
    options?: VerifyOptions,
  ): Promise<{ payload: JWTPayload; header: ProtectedHeaderParameters }> {
    if (!jwt || typeof jwt !== 'string') {
      throw new OAuthProtocolError('invalid_grant', 'JWT token string is required');
    }

    // 1. Decode protected header without verifying to extract kid and alg
    let header: ProtectedHeaderParameters;
    try {
      header = decodeProtectedHeader(jwt);
    } catch {
      throw new OAuthProtocolError('invalid_grant', 'Malformed JWT token header');
    }

    // 2. Algorithm Confusion Defense: Enforce expected algorithm (default RS256 only)
    const allowedAlgorithms = options?.allowedAlgorithms || ['RS256'];
    if (!header.alg || !allowedAlgorithms.includes(header.alg)) {
      getLogger().warn(
        { alg: header.alg, allowedAlgorithms },
        '[SigningService] SECURITY ALERT: Rejected JWT with untrusted or mismatched algorithm',
      );
      throw new OAuthProtocolError(
        'invalid_grant',
        `Unsupported or disallowed signing algorithm: ${header.alg}`,
      );
    }

    // 3. Key Confusion Defense: Extract and resolve kid
    if (!header.kid) {
      getLogger().warn('[SigningService] Rejected JWT with missing kid header parameter');
      throw new OAuthProtocolError('invalid_grant', 'Missing kid in JWT header');
    }

    const verificationKey = await this.keyManager.getKeyByKid(header.kid);
    if (!verificationKey) {
      getLogger().warn(
        { kid: header.kid },
        '[SigningService] Rejected JWT: Key ID not found, invalid, or retired',
      );
      throw new OAuthProtocolError(
        'invalid_grant',
        `Signing key '${header.kid}' is unknown, expired, or retired`,
      );
    }

    // 4. Verify cryptographic signature with the retrieved public key
    try {
      const verifyResult = await jwtVerify(jwt, verificationKey.publicKey, {
        algorithms: [verificationKey.algorithm],
        issuer: options?.issuer,
        audience: options?.audience,
        clockTolerance: options?.clockTolerance,
      });

      return {
        payload: verifyResult.payload,
        header: verifyResult.protectedHeader,
      };
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Signature verification failed';
      getLogger().warn({ err, kid: header.kid }, '[SigningService] JWT verification failed');
      throw new OAuthProtocolError('invalid_grant', `Invalid token: ${message}`);
    }
  }

  /**
   * Retrieves the currently active signing key metadata and public JWK.
   */
  async getCurrentSigningKey(): Promise<{ kid: string; algorithm: string; publicKeyJwk: PublicJWK }> {
    const active = await this.keyManager.getActiveKey();
    const jwk = active.publicKey.export({ format: 'jwk' });

    return {
      kid: active.kid,
      algorithm: active.algorithm,
      publicKeyJwk: {
        kty: 'RSA',
        use: 'sig',
        alg: active.algorithm,
        kid: active.kid,
        n: jwk.n as string,
        e: jwk.e as string,
      },
    };
  }
}

export const signingService = new SigningService();
