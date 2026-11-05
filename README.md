# Alethia Backend

Alethia is a distributed Identity and Access Management (IAM) system and OAuth 2.0 / OpenID Connect (OIDC) identity provider.

## Tech Stack

- **Runtime**: Node.js
- **Language**: TypeScript (strict mode)
- **Framework**: Express
- **Database**: MongoDB with Mongoose ODM
- **Validation**: Zod
- **Hashing**: Argon2
- **Tokens/JWK**: Jose
- **Logging**: Pino structured logger
- **Testing**: Vitest + Supertest
- **Code Quality**: ESLint + Prettier

## Compulsory Correlation Headers

Every incoming HTTP request must include the following 3 headers:

| Header                  | Type             | Description                                             |
| ----------------------- | ---------------- | ------------------------------------------------------- |
| `urc`                   | UUID-v4          | Unique reference code for distributed tracing           |
| `unique-reference-code` | UUID-v4          | Must match `urc` identically                            |
| `clientTimestamp`       | 13-digit integer | Unix epoch millisecond timestamp (e.g. `1710532800000`) |

If any header is missing, malformed, or mismatched, the request is rejected with HTTP `400 Bad Request`.

## Getting Started

### Prerequisites

- Node.js >= 20
- MongoDB instance (local or remote)

### Installation

```bash
npm install
```

### Environment Configuration

Copy `.env.example` to `.env` and adjust the variables:

```bash
cp .env.example .env
```

### Running the Server

```bash
# Development mode with hot-reloading
npm run dev

# Production build
npm run build
npm start
```

### Testing & Linting

```bash
# Run unit and integration tests
npm test

# Run ESLint
npm run lint

# Format code
npm run format
```

## API Endpoints

### Health Check

```http
GET /health
```

#### Required Headers

- `urc: <uuid-v4>`
- `unique-reference-code: <same-uuid-v4>`
- `clientTimestamp: <13-digit-timestamp>`

#### Response

```json
{
  "status": "ok"
}
```
