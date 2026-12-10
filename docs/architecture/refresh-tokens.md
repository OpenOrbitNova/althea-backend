# Epic 17 — Refresh Tokens Architecture & Lifecycle

This document specifies Alethia's OAuth 2.0 / OpenID Connect refresh token management system, covering issuance, rotation, family-based replay attack detection, and tenant/application boundary preservation.

---

## 1. Refresh Token Principles & Security Invariants

1. **Opaque & Cryptographically High Entropy**:
   - Refresh tokens are issued with 256 bits (32 bytes) of cryptographic entropy formatted with prefix `rt_<base64url>`.
   - Raw tokens are returned exclusively over HTTPS to authorized clients and **never stored in plaintext or database columns**.

2. **Secure Token Hashing**:
   - The database persists only the hexadecimal SHA-256 digest (`tokenHash`) of the refresh token.
   - Database dumps or read-only leaks cannot compromise active refresh tokens.

3. **Strict Boundary Binding**:
   - Every refresh token is immutably bound to:
     - `userId`: Global user identity.
     - `applicationId`: Target client application.
     - `organizationId`: Tenant organization.
     - `sessionId`: Associated login session.
     - `familyId`: Rotation lineage tracking ID.
     - `scopes`: Scopes authorized at initial consent/authorization.

4. **Atomic Single-Use Token Rotation (ALE-BE-049)**:
   - When a refresh token is presented at `POST /oauth/token` with `grant_type=refresh_token`, it is atomically transitioned from `ACTIVE` to `USED` via MongoDB atomic find-and-modify operations.
   - A newly generated refresh token (`rt_...`) is issued within the identical `familyId`.
   - The old token's `replacedByTokenId` references the successor token ID.

5. **Reuse Detection & Compromise Revocation (ALE-BE-050)**:
   - If an already-consumed (`status: 'USED'`) token is presented:
     1. Suspected token theft or replay is identified.
     2. The entire token family (`familyId`) is immediately revoked (`status: 'REVOKED'`).
     3. The active session in both `Session` and `ApplicationSession` is revoked.
     4. A high-priority audit event `REFRESH_TOKEN_REUSE_DETECTED` is recorded.
     5. HTTP 400 `invalid_grant` is returned. No tokens are issued.

6. **Downscoping Support (RFC 6749 Section 6)**:
   - A client may optionally request a subset of originally granted scopes via the `scope` parameter.
   - Any request containing scopes outside the initial grant is rejected with `invalid_scope`.

---

## 2. Refresh Token Lifecycle

```text
User authenticates (offline_access requested)
       │
       ▼
Authorization Code Exchange
       │
       ├── Access Token AT1
       ├── ID Token ID1 (if openid)
       └── Refresh Token RT1 (familyId: fam_1, status: ACTIVE)
             │
             ▼ Access token expires
Token Refresh (POST /oauth/token, grant_type=refresh_token, refresh_token=RT1)
       │
       ├── RT1 marked USED atomically
       ├── RT2 issued (familyId: fam_1, status: ACTIVE)
       ├── Access Token AT2
       └── ID Token ID2 (if openid)
             │
             ├── Normal Path: Client presents RT2 for next refresh ──> RT3 issued
             │
             └── Replay/Theft Path: Attacker presents RT1 again
                   │
                   ▼
             REUSE DETECTED!
                   ├── Revoke all tokens in family fam_1 (RT1, RT2, RT3)
                   ├── Revoke associated user session
                   ├── Log REFRESH_TOKEN_REUSE_DETECTED audit event
                   └── Return HTTP 400 invalid_grant
```

---

## 3. Storage Model (`refresh_tokens` Collection)

| Field | Type | Description |
|---|---|---|
| `tokenId` | `String` | Unique internal public identifier (`rkt_...`) |
| `sessionId` | `String` | Associated login session ID |
| `userId` | `ObjectId` | User reference |
| `applicationId` | `ObjectId` | Registered application reference |
| `organizationId` | `ObjectId` | Tenant organization reference |
| `tokenHash` | `String` | SHA-256 hash of raw refresh token |
| `status` | `Enum` | `ACTIVE`, `USED`, `REVOKED`, `EXPIRED` |
| `familyId` | `String` | Rotation family grouping ID |
| `scopes` | `Array<String>` | Granted scopes |
| `issuedAt` | `Date` | Timestamp when issued |
| `expiresAt` | `Date` | Expiration timestamp (default 30 days) |
| `lastUsedAt` | `Date?` | Timestamp when token was consumed for rotation |
| `revokedAt` | `Date?` | Timestamp when revoked |
| `replacedByTokenId` | `String?` | Points to successor token ID |

### Indexes
- `{ tokenHash: 1, status: 1 }`
- `{ familyId: 1, status: 1 }`
- `{ userId: 1, applicationId: 1 }`
- `{ expiresAt: 1 }`

---

## 4. Endpoints & Protocol Conformance

### Token Endpoint
- **URL**: `POST /oauth/token`
- **Headers**:
  - `Content-Type: application/x-www-form-urlencoded` or `application/json`
- **Parameters**:
  - `grant_type`: `"refresh_token"`
  - `refresh_token`: `"rt_..."`
  - `client_id`: `"alethia_app_..."`
  - `client_secret`: *(optional if client credentials used)*
  - `scope`: *(optional, downscoping)*
- **Response**:
  ```json
  {
    "access_token": "eyJhbGciOiJSUzI1NiIs...",
    "token_type": "Bearer",
    "expires_in": 900,
    "refresh_token": "rt_new_token_value...",
    "id_token": "eyJhbGciOiJSUzI1NiIs...",
    "scope": "openid profile offline_access"
  }
  ```

