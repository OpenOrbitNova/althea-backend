# Logout Architecture, Token Revocation & Open Redirect Defense

## 1. Overview & Architectural Principles

Logout in Alethia accounts for multiple layers of authentication and isolation:
1. The user's centralized Alethia browser session (`alethia_session`).
2. Application-specific sessions (`ApplicationSession`).
3. Refresh token rotation families (`RefreshToken`).
4. OAuth 2.0 access and ID tokens.
5. OpenID Connect (OIDC) RP-initiated logout and single logout lifecycle.

```text
               ┌──────────────────────────────────────────────┐
               │         Alethia Browser Session              │
               │            (alethia_session)                 │
               └──────────────────────┬───────────────────────┘
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
      ┌─────────────────────────┐           ┌─────────────────────────┐
      │  Application Session A   │           │  Application Session B   │
      └────────────┬────────────┘           └────────────┬────────────┘
                   │                                     │
                   ▼                                     ▼
      ┌─────────────────────────┐           ┌─────────────────────────┐
      │   Refresh Token Family  │           │   Refresh Token Family  │
      │        (Client A)       │           │        (Client B)       │
      └─────────────────────────┘           └─────────────────────────┘
```

When a user or relying party explicitly terminates authentication, Alethia ensures that:
- Deleting a browser cookie alone does not leave active server-side tokens valid.
- Revoking a session cascades invalidation to associated refresh-token families.
- OAuth token revocation (RFC 7009) prevents credential leakage while enforcing client ownership boundaries.
- OIDC RP-initiated logout strictly defends against open-redirect vulnerabilities.

---

## 2. Logout Layers & Capabilities

| Capability | Endpoint | Specification / Story | Primary Actor | Actions Performed |
| :--- | :--- | :--- | :--- | :--- |
| **Current Session Logout** | `POST /api/v1/auth/logout` | ALE-BE-057 | End User (Browser) | Revokes current session, cascades to refresh tokens and app sessions, clears cookies, emits `LOGOUT` audit log. Idempotent. |
| **OAuth Token Revocation** | `POST /oauth/revoke` | RFC 7009 / ALE-BE-058 | Client Application (RP) | Authenticates client (Basic or body), validates token client binding, revokes refresh token family, emits `TOKEN_REVOKED` audit log. Returns 200 OK without leaking existence. |
| **OIDC RP-Initiated Logout** | `GET /oidc/logout`<br>`POST /oidc/logout` | OIDC RP-Initiated Logout 1.0 / ALE-BE-059 | Relying Party / User Agent | Validates `id_token_hint`, enforces strict redirect URI whitelist against registered application URIs, terminates user session & refresh tokens, redirects user agent. |

---

## 3. Current Session Logout (ALE-BE-057)

- **Endpoint**: `POST /api/v1/auth/logout`
- **Authentication**: `alethia_session` cookie or `x-session-id` header.
- **Cascading Invalidation**:
  1. Locates session in `Session` model.
  2. Enforces ownership: verifies that authenticated user matches `session.userId`.
  3. Updates session status to `REVOKED` with `revokedReason = 'USER_LOGOUT'` and `revokedAt = new Date()`.
  4. Cascades revocation to `RefreshToken.updateMany({ sessionId }, { status: 'REVOKED', revokedAt: new Date() })`.
  5. Cascades revocation to `ApplicationSession.updateMany({ sessionId }, { status: 'REVOKED', revokedReason: 'USER_LOGOUT' })`.
  6. Clears `alethia_session` and `refreshToken` cookies from browser response.
  7. Emits `LOGOUT` event in `AuditLog`.
- **Idempotency**: Safe to invoke repeatedly or with an already revoked session; returns HTTP 200 without throwing 500 or corrupting state.

---

## 4. OAuth 2.0 Token Revocation (RFC 7009 / ALE-BE-058)

- **Endpoint**: `POST /oauth/revoke` (and `POST /api/v1/oauth/revoke`)
- **Headers**: `Cache-Control: no-store`, `Pragma: no-cache`
- **Client Authentication**:
  - Requires valid client credentials via HTTP Basic Auth (`Authorization: Basic base64(client_id:client_secret)`) or request body (`client_id` + `client_secret`).
  - Rejects unauthenticated or invalid clients with HTTP 401 `invalid_client` and `WWW-Authenticate: Basic`.
  - Rejects inactive or deactivated applications.
- **Security & RFC 7009 Compliance**:
  - Parameter `token` is required (returns HTTP 400 `invalid_request` if missing).
  - Parameter `token_type_hint` is optional (`refresh_token` or `access_token`).
  - Tokens are hashed with SHA-256 before database lookup.
  - **Cross-Client Isolation**: If a token exists in the database but was issued to a different client (`refreshToken.applicationId !== app._id`), the request is rejected with HTTP 403 `unauthorized_client` to prevent unauthorized cross-client revocation.
  - **Non-Leakage Policy**: If the token is unknown, expired, or invalid, the authorization server responds with HTTP 200 OK without disclosing whether the token existed.
  - **Family Revocation**: Upon valid revocation, the entire refresh token family is marked `REVOKED`, ensuring that rotated tokens cannot be replayed or exchanged.
  - Emits `TOKEN_REVOKED` in `AuditLog`.

---

## 5. OpenID Connect RP-Initiated Logout (ALE-BE-059)

- **Endpoints**: `GET /oidc/logout` and `POST /oidc/logout` (also mirrored at `/oauth/logout`)
- **Parameters**:
  - `id_token_hint` *(optional)*: Cryptographically signed ID token previously issued to the relying party.
  - `post_logout_redirect_uri` *(optional)*: URL where the client requests the user agent to be redirected.
  - `state` *(optional)*: Opaque client state forwarded back upon redirection.
  - `client_id` *(optional)*: Registered client identifier.

### Strict Open Redirect Prevention:
1. **Client Identity Binding**: If `post_logout_redirect_uri` is supplied, an identified client is strictly required (via `id_token_hint`'s `aud` claim or explicit `client_id`). Anonymous or clientless redirect requests are rejected with HTTP 400 `invalid_request`.
2. **Fragment Rejection**: Any `post_logout_redirect_uri` containing a `#` fragment is rejected immediately with HTTP 400 `invalid_request` per RFC 6749 Section 3.1.2.
3. **Exact URI Whitelisting**: The target URI is parsed, validated, and strictly compared against the application's pre-registered URIs in `ApplicationRedirectUri` (`ApplicationRedirectUri.findOne({ applicationId: app._id, uri: normalizedUri })`). If not registered, the request is rejected with HTTP 400 `invalid_request_uri`.
4. **ID Token Verification**: If `id_token_hint` is provided, its RS256 signature, issuer, and structure are verified using `idTokenService.verifyIdToken`. A clock tolerance is granted to permit recently expired ID tokens for logout hints.

### Response Behavior:
- When a valid `post_logout_redirect_uri` is present: HTTP 302 Redirect to the URI, preserving `state` if supplied.
- When no redirect URI is requested:
  - If the client requests HTML (browser navigation): redirects to `/login?logged_out=true`.
  - If the client requests JSON (REST client): responds with HTTP 200 `{ status: 'success', message: 'Logged out successfully' }`.

---

## 6. OIDC Discovery Integration

Alethia advertises token revocation and OIDC RP-initiated logout in its OpenID Connect Discovery document (`/.well-known/openid-configuration`):

```json
{
  "issuer": "https://auth.alethia.com",
  "revocation_endpoint": "https://auth.alethia.com/oauth/revoke",
  "end_session_endpoint": "https://auth.alethia.com/oidc/logout"
}
```

