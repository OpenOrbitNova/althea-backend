# Single Sign-On (SSO) Architecture & Security Model

## 1. Overview

Alethia serves as a centralized Identity Provider (IdP) supporting Single Sign-On (SSO) across applications registered within an organization. Users authenticate once with Alethia and subsequently gain access to multiple applications within the same organization without re-entering credentials.

```text
Organization: Acme Corp

        Alethia Identity
               │
         Browser Session
               │
        ┌──────┴──────┐
        ▼             ▼
  Application A  Application B
        │             │
        ▼             ▼
  OAuth Tokens   OAuth Tokens
```

---

## 2. Fundamental Architectural Distinction

A critical security principle of Alethia's identity model is the separation of identities:

```text
Alethia Browser Session  ≠  Application Session  ≠  OAuth Access Token
```

- **Alethia Browser Session**: Represents that a browser and user are authenticated with Alethia. Maintained through a secure, server-controlled `alethia_session` cookie. Answers: *"Who is this user?"*
- **Application Session**: Represents that an application has received authorization to act on behalf of this user. Tracked per application context. Answers: *"Is this user allowed into this app?"*
- **OAuth Access Token**: A signed, short-lived bearer credential allowing a client application to access protected resource APIs. Answers: *"What scopes may this client exercise on behalf of this user?"*

The Alethia browser session enables SSO, but application-specific OAuth authorization codes and tokens remain independent.

---

## 3. Browser Session & Cookie Security (ALE-BE-055)

The centralized Alethia browser session is established upon successful authentication through password, Google OAuth, GitHub OAuth, or SSO.

### Cookie Configuration:
- **Cookie Name**: `alethia_session`
- **Payload**: Opaque cryptographically random identifier (`ses_<base64url>`) providing 192 bits of high-entropy randomness.
- **Attributes**:
  - `HttpOnly`: Strictly prevents access from client-side JavaScript (`document.cookie`), mitigating XSS-based session extraction.
  - `Secure`: Transmitted strictly over TLS in production (`process.env.NODE_ENV === 'production'`).
  - `SameSite`: `lax`, permitting top-level cross-site navigation during standard OAuth redirects while defending against Cross-Site Request Forgery (CSRF).
  - `Expires`: Bound to `SESSION_TTL_DAYS` (default 7 days).
- **Server-Side Invariants**:
  - Raw session IDs cannot be used directly as OAuth API bearer tokens (e.g. `/oauth/userinfo` strictly requires asymmetric signed JWT access tokens).
  - Sessions are invalidated immediately upon user logout, individual session revocation, global logout, or account suspension.
  - Inactive/deleted user accounts automatically invalidate any associated active browser sessions.

---

## 4. SSO Detection & Continuation Flow (ALE-BE-056 & ALE-FE-021)

### First Application (No Active Session)
1. User visits Application A and initiates OAuth flow: `GET /oauth/authorize?...`
2. Backend checks for an existing `alethia_session` cookie; none found.
3. User is redirected to hosted login UI (`/oauth/authorize?transaction_id=...`).
4. User enters credentials or authenticates via social provider.
5. Alethia validates credentials, establishes a server-side session, sets `alethia_session` cookie, generates an authorization code, and redirects back to Application A.

### Second Application (SSO Available)
1. User visits Application B within the same organization: `GET /oauth/authorize?...`
2. Backend extracts `alethia_session` cookie and invokes `sessionService.validateSession(sessionId)`.
3. If session is valid and active, tenant membership and application access are verified.
4. User is presented with the **SSO Continuation Screen**:
   - Application identity is clearly displayed from trusted backend data.
   - User account is displayed: "Welcome back, {User}".
   - "Continue as {User}" primary action.
   - "Use another account" alternative action.
   - "Cancel" returning `error=access_denied`.
5. Upon user confirmation (`POST /api/v1/oauth/transactions/:transactionId/continue`):
   - Server re-verifies session and tenant isolation.
   - Authorization code is minted for Application B and bound to the PKCE challenge, client, redirect URI, user, and session.
   - Transaction is marked `COMPLETED` (preventing replay attacks).
   - User is redirected to Application B callback URL with the code.

---

## 5. Multi-Tenant Isolation & Security Protections

SSO strictly respects organizational and application access boundaries:

```text
Valid Alethia Session
         +
Valid Application
         +
Valid OAuth Request & PKCE
         +
Valid Organization Membership & Application Access
         =
Authorization Granted
```

### Security Rules:
1. **Cross-Tenant Isolation**: A user authenticated under Organization A cannot SSO into an application owned by Organization B. When attempted, `getTransactionDetails` marks SSO as unavailable with an explanation, and `continue` rejects with `403 Forbidden (access_denied)`.
2. **No Identity Spoofing**: Client-supplied query parameters or request bodies cannot override the user identity (`sub`). The authenticated user is strictly determined by the server-side validated session.
3. **No OAuth Bypasses**: SSO never skips client validation, redirect URI matching, scope validation, PKCE checks, or application status checks.
4. **Prompt Handling**:
   - `prompt=login`: Bypasses existing SSO session, forcing fresh credential entry.
   - `prompt=none`: Requires immediate authorization; if no session exists or user is not authorized, fails immediately with `403 Forbidden (login_required)` without rendering UI.

