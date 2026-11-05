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
5. **Domain Routes**: Handlers for identity, OAuth2, OIDC, etc.
6. **Error Handling**: Catches unhandled exceptions and formats uniform error envelopes.
