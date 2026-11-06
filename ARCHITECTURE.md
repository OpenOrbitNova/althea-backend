# Alethia Backend Architecture

## Overview

Alethia Backend is a standalone, domain-driven identity service. It owns the canonical authentication, authorization, and IAM data stores, and exposes contracts via documented REST endpoints and OpenAPI specifications.

## Directory Structure

```
alethia-backend/
│
├── src/
│   ├── modules/              # Domain-driven feature modules
│   │   ├── identity/         # User identity & credentials
│   │   ├── organizations/    # Tenants & organization hierarchies
│   │   ├── applications/     # Client applications & credentials
│   │   ├── authorization/    # Policies, roles & permissions
│   │   ├── oauth/            # OAuth 2.0 endpoints & flows
│   │   ├── oidc/             # OpenID Connect flows & userinfo
│   │   ├── sessions/         # User sessions & revocation
│   │   ├── tokens/           # JWT, refresh tokens & signing
│   │   ├── providers/        # External identity providers
│   │   ├── security/         # Rate limiting, CSRF, brute force defense
│   │   └── audit/            # Structured audit trail
│   │
│   ├── infrastructure/       # Technical platform adapters
│   │   ├── database/         # MongoDB connection & schemas
│   │   ├── cache/            # Redis / memory caching
│   │   ├── crypto/           # Argon2, JWKS, key management
│   │   ├── queues/           # Background tasks & workers
│   │   └── secrets/          # Secret management
│   │
│   ├── middleware/           # HTTP middlewares (tracing, auth, errors)
│   ├── config/               # Zod-validated configuration & logger
│   ├── shared/               # Cross-cutting constants & utilities
│   └── server.ts             # Express bootstrap & lifecycle
│
├── tests/
│   ├── unit/                 # Unit tests
│   └── integration/          # Integration & API tests
│
├── docs/                     # Architecture & API documentation
├── Dockerfile
├── package.json
└── README.md
```

## Middleware Pipeline

1. **Helmet**: Secures HTTP response headers.
2. **CORS**: Enforces origin validation.
3. **Body Parsers**: JSON and urlencoded body decoding.
4. **Correlation Tracing**: Validates compulsory correlation headers (`urc`, `unique-reference-code`, `clientTimestamp`).
5. **Domain Routes**: Handlers for identity, organizations, OAuth2, OIDC, etc.
6. **Error Handling**: Catches unhandled exceptions and formats uniform error envelopes.

## Organization Multi-Tenancy Architecture (Epic 4)

Alethia models tenants as **Organizations**. Each organization serves as a multi-tenant isolation boundary for future applications, credentials, and member RBAC.

```text
Alethia Global User
    │
    ├── Personal Identity (User + PasswordCredential)
    │
    └── Organizations (Tenant Workspaces)
          │
          ├── Organization Members (Role: OWNER, ADMIN, DEVELOPER, VIEWER)
          │
          └── Applications (Epic 5)
```

### Key Principles:
- **Server-Derived Ownership**: The client can never specify or override `ownerId`. Ownership is established exclusively from the authenticated session principal (`req.userId`).
- **Atomic Creation**: Creating an organization concurrently inserts the `Organization` document and an `OrganizationMember` with `role: 'OWNER'`. Failures trigger an immediate rollback to prevent orphaned tenants.
- **Tenant Isolation**: Every organization operation verifies user membership server-side. Users cannot retrieve, modify, or deactivate organizations they do not belong to.
- **Audit Trail**: Tenant lifecycle events (`ORGANIZATION_CREATED`, `ORGANIZATION_UPDATED`, `ORGANIZATION_DELETED`) are audited with correlation metadata.

## Organization RBAC & Member Management (Epic 5)

Alethia enforces isolated Role-Based Access Control per tenant. A user's role in Organization A has zero influence on their permissions in Organization B.

### Three-Level Authorization Model:

```text
Request
  │
  ▼
1. Authentication (`requireAuth`) ──► 401 if missing/invalid session
  │
  ▼
2. Tenant Membership (`requireOrganizationMember`) ──► 403 if not a member
  │
  ▼
3. Permission Check (`requireOrganizationPermission`) ──► 403 if role insufficient
  │
  ▼
Controller / Service / Data Store
```

### Initial Role Matrix:

| Permission | OWNER | ADMIN | DEVELOPER | VIEWER |
|---|:---:|:---:|:---:|:---:|
| `org:view` | ✅ | ✅ | ✅ | ✅ |
| `org:update` | ✅ | ✅ | ❌ | ❌ |
| `org:delete` | ✅ | ❌ | ❌ | ❌ |
| `member:view` | ✅ | ✅ | ✅ | ✅ |
| `member:add` | ✅ | ✅ | ❌ | ❌ |
| `member:update_role` | ✅ | ✅ | ❌ | ❌ |
| `member:remove` | ✅ | ✅ | ❌ | ❌ |
| `application:view` | ✅ | ✅ | ✅ | ✅ |
| `application:create` | ✅ | ✅ | ✅ | ❌ |
| `application:manage` | ✅ | ✅ | ✅ | ❌ |
| `security:manage` | ✅ | ✅ | ❌ | ❌ |
| `ownership:manage` | ✅ | ❌ | ❌ | ❌ |

### Member Management Security:
- **Ownership Invariants**: Exactly one owner per organization. The owner cannot be downgraded or removed via member endpoints.
- **Global Identity Decoupling**: Removing an organization member deletes only the tenant membership (`OrganizationMember`) record, preserving the user's global Alethia account and other tenant memberships.
- **Audit Logging**: Emits `ORGANIZATION_MEMBER_ADDED`, `ORGANIZATION_MEMBER_ROLE_CHANGED`, and `ORGANIZATION_MEMBER_REMOVED` with actor and target correlation metadata.


