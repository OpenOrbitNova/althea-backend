# Architecture & ADR: Asymmetric Signing Infrastructure (Epic 15)

## 1. Overview & Context

Alethia acts as a centralized Identity Provider and OAuth 2.0 / OpenID Connect Authorization Server. To issue tokens that external client applications and resource servers can independently verify without access to Alethia's private secrets, Alethia employs asymmetric public-key cryptography.

This document describes the design, key lifecycle, cryptographic choices, and security invariants implemented in Epic 15 (`ALE-BE-043`, `ALE-BE-044`, `ALE-BE-045`).

---

## 2. Architectural Decisions (ADR)

### ADR 1: Asymmetric Cryptography (RS256)
- **Decision**: Token issuance uses asymmetric RSA key pairs (2048-bit modulus) with SHA-256 (`RS256`).
- **Rationale**: Symmetric signing (`HS256`) requires sharing the signing secret with any resource server validating signatures, creating secret leakage risks. Asymmetric cryptography allows publishing the public key via JWKS while strictly keeping the private key isolated inside Alethia's backend.
- **Future Extensibility**: The `SigningService` abstraction supports plugging in elliptic curve algorithms (`ES256`, `EdDSA`) or KMS adapters without modifying token issuance code.

### ADR 2: Key Storage & Master Encryption
- **Decision**: Private signing keys are encrypted at rest using AES-256-GCM (`encrypt()` in `src/infrastructure/crypto/encryption.ts`) before being stored in the database. The Mongoose model marks `privateKeyEncrypted` with `select: false` so standard queries never retrieve private key bytes.
- **Rationale**: Prevents accidental leakage through database dumps, normal query results, or JSON serialization.

### ADR 3: Key Identifier (`kid`) & Isolation of Business Logic
- **Decision**: Every signing key has an immutable, unique `kid`. Token generating modules (`AccessTokenService`, `IdTokenService`) never directly access private keys or environment variables; they consume `signingService.sign()` and `signingService.verify()`.
- **Rationale**: Isolates key lifecycle management, caching, rotation, and algorithm enforcement from business domain logic.

---

## 3. Key Lifecycle Management

Alethia models key lifecycle with four states:

```text
GENERATED ──► ACTIVE ──► RETIRING ──► RETIRED
```

1. **`GENERATED`**: Key pair has been created and securely stored, but not yet designated for signing new tokens.
2. **`ACTIVE`**: Exactly one key is active at any time for signing newly generated JWTs. The public key is exposed in the JWKS.
3. **`RETIRING`**: The key was previously active. It is no longer used for signing new tokens, but its public key remains published in JWKS to verify previously issued tokens that have not yet expired.
4. **`RETIRED`**: The key's tokens have all expired. The key is completely excluded from JWKS exposure and rejected during verification.

---

## 4. Endpoints

### 4.1. JSON Web Key Set (`GET /.well-known/jwks.json`)
- **Public & Unauthenticated**: Accessible by any client application or resource server.
- **RFC 7517 Compliant**: Returns `{ "keys": [...] }` containing public RSA components (`kty: "RSA"`, `use: "sig"`, `alg: "RS256"`, `kid`, `n`, `e`).
- **Zero Leakage**: Private RSA components (`d`, `p`, `q`, `dp`, `dq`, `qi`) are strictly excluded.
- **Caching**: Employs HTTP `Cache-Control: public, max-age=3600, stale-while-revalidate=600` and `ETag` validation (`304 Not Modified`).

### 4.2. OpenID Connect Discovery (`GET /.well-known/openid-configuration`)
- **RFC 8414 / OIDC Discovery 1.0**: Advertises canonical endpoints:
  - `issuer`: Configured Alethia issuer
  - `authorization_endpoint`: `${issuer}/oauth/authorize`
  - `token_endpoint`: `${issuer}/oauth/token`
  - `jwks_uri`: `${issuer}/.well-known/jwks.json`
  - `response_types_supported`: `["code"]`
  - `grant_types_supported`: `["authorization_code", "refresh_token"]`
  - `id_token_signing_alg_values_supported`: `["RS256"]`
  - `code_challenge_methods_supported`: `["S256", "plain"]`

---

## 5. Security Controls & Defenses

1. **Algorithm Confusion Defense**:
   - `SigningService.verify()` inspects the unprotected header and strictly enforces that `header.alg === 'RS256'`.
   - Reject tokens presenting `alg: 'none'` or symmetric `alg: 'HS256'`.
2. **Key Confusion Defense**:
   - `kid` in token header must match a key in Alethia's key store in `ACTIVE` or `RETIRING` state. Unknown or `RETIRED` keys are rejected.
3. **Private Key Non-Exposure**:
   - `toJSON` on `SigningKey` schema deletes `privateKeyEncrypted`.
   - Schema defines `select: false` on `privateKeyEncrypted`.
   - `getPublishableKeys()` calls `export({ format: 'jwk' })` on `crypto.KeyObject` representing only the public key.

