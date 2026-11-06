# Architecture & Specification: OpenID Connect UserInfo (Epic 16 / ALE-BE-046)

## 1. Overview

The UserInfo endpoint is an OpenID Connect (OIDC Core 1.0 Section 5.3) protected resource that returns claims about the authenticated user based on the scopes granted during the OAuth 2.0 authorization flow.

The endpoint is located at:
```http
GET /oauth/userinfo
POST /oauth/userinfo
```

It is authenticated exclusively using standard Bearer access tokens via the HTTP `Authorization` header:
```http
Authorization: Bearer <access_token>
```

---

## 2. Security Invariants & Principles

1. **Token-Derived Principal**:
   - The user identity is resolved strictly from the verified access token's `sub` claim.
   - Query parameters (such as `?userId=...` or `?email=...`) or body parameters attempting to override user identity are strictly ignored.
2. **Canonical Token Infrastructure**:
   - Token validation reuses the canonical `AccessTokenService` and `SigningService` (RS256 asymmetric signature verification against active/retiring public keys).
3. **Application & Audience Isolation**:
   - The access token identifies the target client application in its `aud` claim.
   - The UserInfo service verifies that the application exists and is `ACTIVE`. Tokens issued for one application cannot be used in another application's context.
4. **User Status Enforcement**:
   - The user account must be `ACTIVE`. If the account is `SUSPENDED`, `DEACTIVATED`, `PENDING`, or deleted, the endpoint returns `401 Unauthorized` (`invalid_token`).
5. **Scope Filtering & Privacy**:
   - **`openid`**: Base OIDC scope; always returns `sub`.
   - **`profile`**: Returns `name`, `given_name`, `family_name`, `preferred_username`, and `picture` when present on the user's profile.
   - **`email`**: Returns `email` and `email_verified`.
   - Claims are never returned without their corresponding scope. Missing optional profile attributes are omitted rather than returned as empty or null.
6. **No Secret Leaks or Sensitive Logging**:
   - Raw access tokens and authorization headers are never logged.
   - Internal credentials (passwords, hashes, refresh tokens, client secrets) are never returned.
   - Response sets `Cache-Control: no-store` and `Pragma: no-cache`.

---

## 3. Standard Claims Matrix

| Claim | Scope Required | Type | Source / Description |
|---|---|---|---|
| `sub` | `openid` | string | Canonical Alethia user ID |
| `name` | `profile` | string | User's full name or display name |
| `given_name` | `profile` | string | User's first name |
| `family_name` | `profile` | string | User's last name |
| `preferred_username` | `profile` | string | Username or email handle |
| `picture` | `profile` | string (URL) | Avatar URL |
| `email` | `email` | string | User's primary email |
| `email_verified` | `email` | boolean | Verification status of primary email |

