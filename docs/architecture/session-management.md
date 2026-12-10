# Epic 18 — Centralized Session Management Architecture

This document specifies Alethia's centralized session-management system, detailing session creation, listing, individual revocation, global revocation (logout everywhere), and lifecycle binding to refresh-token families.

---

## 1. Architectural Invariant: Session ≠ Access Token

In Alethia, sessions and tokens serve distinct security boundaries:

```text
User Identity (Global)
       │
       ▼
    Session (Authenticated Browser / Device Interaction)
       │
       ▼
 Refresh Token Family (Bound to Session & Application)
       │
       ▼
  Access Tokens (Short-Lived, Stateless Credentials for API Access)
```

- **Sessions** represent the stateful relationship between an authenticated user and their browser/client environment.
- **Refresh Tokens** inherit their authorization from the session; revoking a session invalidates its entire refresh-token family.
- **Access Tokens** remain short-lived (15 minutes default) and strictly bounded by audience and tenant scope.

---

## 2. Session Model & Metadata

Stored in MongoDB collection `sessions`:

| Field | Type | Description |
|---|---|---|
| `sessionId` | `String` | Cryptographically unpredictable identifier (`ses_<base64url>`) with 192+ bits of entropy |
| `userId` | `ObjectId` | Reference to authenticated global `User` |
| `applicationId` | `ObjectId?` | Bound client application if authenticated via hosted OAuth flow |
| `organizationId` | `ObjectId?` | Tenant organization context |
| `status` | `Enum` | `ACTIVE`, `REVOKED`, `EXPIRED` |
| `ipAddress` | `String?` | Client IP address |
| `userAgent` | `String?` | Client user agent string |
| `device` | `String?` | Parsed human-readable device/browser information |
| `createdAt` | `Date` | Timestamp when session was initiated |
| `lastActiveAt` | `Date` | Timestamp of last user interaction |
| `expiresAt` | `Date` | Sliding expiration cutoff (default 7 days) |
| `revokedAt` | `Date?` | Timestamp of revocation |
| `revokedReason` | `String?` | Reason for revocation (`USER_REQUEST`, `ADMIN_ACTION`, `REUSE_DETECTED`) |

---

## 3. APIs

### 1. List Active Sessions
- **Endpoint**: `GET /api/v1/users/me/sessions`
- **Security**: Requires authentication (`requireAuth`)
- **Isolation**: Enforces `userId === req.user._id` at database query level.
- **Response**: Array of safe session metadata, including `current: boolean` indicating the requesting session.

### 2. Revoke Individual Session
- **Endpoint**: `DELETE /api/v1/users/me/sessions/:sessionId`
- **Security**: Requires authentication. Ownership verified (`userId === req.user._id`).
- **Cascade**: Inactive session is marked `REVOKED`, and associated `refresh_tokens` and `application_sessions` are revoked.
- **Current Session**: If the current session is revoked, the auth cookie (`alethia_session`) is cleared.

### 3. Revoke All Sessions (Logout Everywhere)
- **Endpoint**: `POST /api/v1/users/me/sessions/revoke-all`
- **Body**: `{ "excludeCurrentSession": true }` (optional)
- **Cascade**: Inactivates all active sessions for the user and invalidates all corresponding refresh-token families.

---

## 4. Audit & Security Events

All session lifecycle actions emit auditable events:
- `SESSION_CREATED`: On login (Password, Google, GitHub, SSO).
- `SESSION_REVOKED`: When an individual session is terminated.
- `ALL_SESSIONS_REVOKED`: When all active sessions are terminated.

