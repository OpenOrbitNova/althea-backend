export const openApiSpec = {
  openapi: '3.1.0',
  info: {
    title: 'Alethia IAM & Identity Provider API',
    version: '0.1.0',
    description:
      'Canonical OpenAPI specification for the Alethia Identity and Access Management platform.',
  },
  servers: [
    {
      url: 'http://localhost:5001',
      description: 'Local development server',
    },
  ],
  paths: {
    '/health': {
      get: {
        summary: 'Health check endpoint',
        description: 'Returns service health and operational status.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'System healthy',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'ok' },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/api/v1/auth/register': {
      post: {
        summary: 'Register a new user account',
        description:
          'Creates a new user record and Argon2id password credential without automatically authenticating.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['email', 'password'],
                properties: {
                  email: {
                    type: 'string',
                    format: 'email',
                    example: 'user@example.com',
                  },
                  password: {
                    type: 'string',
                    format: 'password',
                    minLength: 8,
                    example: 'StrongPassword123!',
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': {
            description: 'User successfully created',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    message: { type: 'string', example: 'User registered successfully' },
                    data: {
                      type: 'object',
                      properties: {
                        user: {
                          type: 'object',
                          properties: {
                            id: { type: 'string' },
                            email: { type: 'string' },
                            status: { type: 'string' },
                            emailVerified: { type: 'boolean' },
                            createdAt: { type: 'string', format: 'date-time' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          '400': { $ref: '#/components/responses/BadRequestError' },
          '409': { $ref: '#/components/responses/ConflictError' },
        },
      },
    },
    '/api/v1/auth/login': {
      post: {
        summary: 'Authenticate with email and password',
        description:
          'Verifies Argon2id password credentials, tracks failed attempts with 15-minute lockouts, and generates a session.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['email', 'password'],
                properties: {
                  email: {
                    type: 'string',
                    format: 'email',
                    example: 'user@example.com',
                  },
                  password: {
                    type: 'string',
                    format: 'password',
                    example: 'StrongPassword123!',
                  },
                },
              },
            },
          },
        },
        responses: {
          '200': {
            description: 'Login successful',
            headers: {
              'Set-Cookie': {
                schema: { type: 'string' },
                description: 'alethia_session cookie',
              },
              'x-session-id': {
                schema: { type: 'string' },
              },
            },
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    message: { type: 'string', example: 'Login successful' },
                    data: {
                      type: 'object',
                      properties: {
                        session: {
                          type: 'object',
                          properties: {
                            sessionId: { type: 'string' },
                            expiresAt: { type: 'string', format: 'date-time' },
                          },
                        },
                        user: {
                          type: 'object',
                          properties: {
                            id: { type: 'string' },
                            email: { type: 'string' },
                            username: { type: 'string', nullable: true },
                            displayName: { type: 'string', nullable: true },
                            status: { type: 'string' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          '400': { $ref: '#/components/responses/BadRequestError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { $ref: '#/components/responses/AuthorizationError' },
        },
      },
    },
    '/api/v1/auth/me': {
      get: {
        summary: 'Get current authenticated user profile and session',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Authenticated user profile',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        user: { type: 'object' },
                        session: { type: 'object' },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/auth/logout': {
      post: {
        summary: 'ALE-BE-057: Invalidate current server session and cascade revocation',
        description:
          'Invalidates current server session, cascades revocation to associated refresh-token families and application sessions, and clears authentication cookies.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Logged out successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    message: { type: 'string', example: 'Logged out successfully' },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/users/me/sessions': {
      get: {
        summary: 'ALE-BE-052: List Active Sessions',
        description: 'Retrieves safe session metadata for all active sessions belonging to the authenticated user.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'List of active user sessions',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        sessions: {
                          type: 'array',
                          items: {
                            type: 'object',
                            properties: {
                              sessionId: { type: 'string', example: 'ses_1234567890abcdef' },
                              application: {
                                type: 'object',
                                properties: {
                                  id: { type: 'string', example: 'app_123' },
                                  name: { type: 'string', example: 'Acme Storefront' },
                                  slug: { type: 'string', example: 'acme-storefront' },
                                },
                              },
                              device: {
                                type: 'object',
                                properties: {
                                  type: { type: 'string', example: 'desktop' },
                                  browser: { type: 'string', example: 'Chrome' },
                                  os: { type: 'string', example: 'macOS' },
                                },
                              },
                              ipAddress: { type: 'string', example: '127.0.0.1' },
                              createdAt: { type: 'string', format: 'date-time' },
                              lastActiveAt: { type: 'string', format: 'date-time' },
                              expiresAt: { type: 'string', format: 'date-time' },
                              status: { type: 'string', example: 'ACTIVE' },
                              current: { type: 'boolean', example: true },
                            },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/users/me/sessions/{sessionId}': {
      delete: {
        summary: 'ALE-BE-053: Revoke Individual Session',
        description: 'Revokes a specific session belonging to the authenticated user and invalidates associated refresh tokens.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          {
            name: 'sessionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'The unique session identifier',
          },
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Session revoked successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        message: { type: 'string', example: 'Session revoked successfully' },
                        sessionId: { type: 'string', example: 'ses_1234567890abcdef' },
                        isCurrentSession: { type: 'boolean', example: false },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/users/me/sessions/revoke-all': {
      post: {
        summary: 'ALE-BE-054: Revoke All Sessions',
        description: 'Terminates all active sessions belonging to the authenticated user and invalidates all associated refresh tokens.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        requestBody: {
          required: false,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  excludeCurrentSession: { type: 'boolean', example: true },
                },
              },
            },
          },
        },
        responses: {
          '200': {
            description: 'All sessions revoked successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        message: { type: 'string', example: 'All active sessions revoked successfully' },
                        revokedCount: { type: 'integer', example: 3 },
                        currentSessionRevoked: { type: 'boolean', example: false },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/users/me/login-history': {
      get: {
        summary: 'ALE-BE-060: Retrieve User Login History',
        description: 'Retrieves sanitized, paginated login and authentication history for the authenticated user.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          {
            name: 'page',
            in: 'query',
            schema: { type: 'integer', default: 1 },
            description: 'Page number',
          },
          {
            name: 'limit',
            in: 'query',
            schema: { type: 'integer', default: 25 },
            description: 'Items per page (max 100)',
          },
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Login history returned successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          id: { type: 'string' },
                          timestamp: { type: 'string', format: 'date-time' },
                          status: { type: 'string', enum: ['SUCCESS', 'FAILURE'] },
                          authenticationMethod: { type: 'string', example: 'PASSWORD' },
                          ipAddress: { type: 'string', example: '127.0.0.1' },
                          userAgent: { type: 'string', example: 'Chrome' },
                          device: { type: 'string', example: 'Chrome on macOS' },
                          application: {
                            type: 'object',
                            properties: {
                              id: { type: 'string' },
                              name: { type: 'string' },
                            },
                          },
                        },
                      },
                    },
                    pagination: {
                      type: 'object',
                      properties: {
                        page: { type: 'integer', example: 1 },
                        limit: { type: 'integer', example: 25 },
                        total: { type: 'integer', example: 1 },
                        totalPages: { type: 'integer', example: 1 },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/users/me/identities': {
      get: {
        summary: 'ALE-BE-061: List Connected Authentication Identities',
        description: 'Returns safe metadata about external identities connected to the authenticated user.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Connected identities returned successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          id: { type: 'string', example: '672b1234567890abcdef1234' },
                          provider: { type: 'string', example: 'GOOGLE' },
                          email: { type: 'string', example: 'user@gmail.com' },
                          connectedAt: { type: 'string', format: 'date-time' },
                          lastUsedAt: { type: 'string', format: 'date-time' },
                        },
                      },
                    },
                    hasPassword: { type: 'boolean', example: true },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/users/me/identities/{identityId}': {
      delete: {
        summary: 'ALE-BE-061: Disconnect External Identity',
        description: 'Disconnects an external identity. Rejects if this is the user sole authentication method.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          {
            name: 'identityId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Identity ID or provider name (e.g. google, github)',
          },
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Identity successfully disconnected',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    message: { type: 'string', example: 'Account identity successfully disconnected' },
                  },
                },
              },
            },
          },
          '400': { description: 'Cannot remove sole authentication method' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Cannot disconnect an identity belonging to another user' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/.well-known/jwks.json': {
      get: {
        summary: 'ALE-BE-044: JSON Web Key Set (JWKS) endpoint',
        description: 'Exposes Alethia public asymmetric signing keys used to verify RS256 token signatures.',
        responses: {
          '200': {
            description: 'Public JSON Web Key Set',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['keys'],
                  properties: {
                    keys: {
                      type: 'array',
                      items: {
                        type: 'object',
                        required: ['kty', 'use', 'alg', 'kid', 'n', 'e'],
                        properties: {
                          kty: { type: 'string', example: 'RSA' },
                          use: { type: 'string', example: 'sig' },
                          alg: { type: 'string', example: 'RS256' },
                          kid: { type: 'string', example: 'key_1730880000000_abcd' },
                          n: { type: 'string', description: 'Base64URL-encoded RSA modulus' },
                          e: { type: 'string', example: 'AQAB', description: 'Base64URL-encoded RSA exponent' },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/.well-known/openid-configuration': {
      get: {
        summary: 'ALE-BE-045: OpenID Connect Discovery endpoint',
        description: 'Returns metadata describing Alethia OpenID Connect configuration and endpoints.',
        responses: {
          '200': {
            description: 'OpenID Connect Discovery document',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: [
                    'issuer',
                    'authorization_endpoint',
                    'token_endpoint',
                    'jwks_uri',
                    'response_types_supported',
                    'grant_types_supported',
                    'subject_types_supported',
                    'id_token_signing_alg_values_supported',
                  ],
                  properties: {
                    issuer: { type: 'string', example: 'https://auth.alethia.com' },
                    authorization_endpoint: { type: 'string', example: 'https://auth.alethia.com/oauth/authorize' },
                    token_endpoint: { type: 'string', example: 'https://auth.alethia.com/oauth/token' },
                    jwks_uri: { type: 'string', example: 'https://auth.alethia.com/.well-known/jwks.json' },
                    response_types_supported: { type: 'array', items: { type: 'string' } },
                    grant_types_supported: { type: 'array', items: { type: 'string' } },
                    subject_types_supported: { type: 'array', items: { type: 'string' } },
                    id_token_signing_alg_values_supported: { type: 'array', items: { type: 'string' } },
                    scopes_supported: { type: 'array', items: { type: 'string' } },
                    token_endpoint_auth_methods_supported: { type: 'array', items: { type: 'string' } },
                    code_challenge_methods_supported: { type: 'array', items: { type: 'string' } },
                    claims_supported: { type: 'array', items: { type: 'string' } },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/oauth/authorize': {
      get: {
        summary: 'ALE-BE-036: OAuth 2.0 / OpenID Connect authorization endpoint',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'client_id',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Registered client ID of the application',
          },
          {
            name: 'redirect_uri',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Registered callback URI of the client application',
          },
          {
            name: 'response_type',
            in: 'query',
            required: true,
            schema: { type: 'string', example: 'code' },
            description: 'OAuth 2.0 response type (must be code)',
          },
          {
            name: 'scope',
            in: 'query',
            required: false,
            schema: { type: 'string', example: 'openid profile email' },
            description: 'Space-delimited OAuth scopes',
          },
          {
            name: 'state',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'Opaque client state value for CSRF mitigation',
          },
          {
            name: 'code_challenge',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'PKCE code challenge',
          },
          {
            name: 'code_challenge_method',
            in: 'query',
            required: false,
            schema: { type: 'string', example: 'S256' },
            description: 'PKCE method (S256)',
          },
          {
            name: 'nonce',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'OpenID Connect nonce',
          },
        ],
        responses: {
          '200': { description: 'Authorization transaction initiated or authenticated' },
          '302': { description: 'Browser redirection to hosted login or client callback' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Application is inactive or deactivated' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/oauth/token': {
      post: {
        summary: 'ALE-BE-039 & ALE-BE-048: OAuth 2.0 / OpenID Connect Token Endpoint',
        description: 'Exchanges an authorization code or refresh token for access token, ID token, and rotated refresh token.',
        requestBody: {
          required: true,
          content: {
            'application/x-www-form-urlencoded': {
              schema: {
                type: 'object',
                required: ['grant_type', 'client_id'],
                properties: {
                  grant_type: { type: 'string', enum: ['authorization_code', 'refresh_token'], example: 'authorization_code' },
                  code: { type: 'string', example: 'ac_AbCdEf1234...' },
                  redirect_uri: { type: 'string', example: 'https://client.example.com/callback' },
                  client_id: { type: 'string', example: 'alethia_app_123...' },
                  client_secret: { type: 'string', example: 'alethia_sec_123...' },
                  code_verifier: { type: 'string', example: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' },
                  refresh_token: { type: 'string', example: 'rt_123...' },
                  scope: { type: 'string', example: 'openid profile email' },
                },
              },
            },
            'application/json': {
              schema: {
                type: 'object',
                required: ['grant_type', 'client_id'],
                properties: {
                  grant_type: { type: 'string', enum: ['authorization_code', 'refresh_token'], example: 'authorization_code' },
                  code: { type: 'string', example: 'ac_AbCdEf1234...' },
                  redirect_uri: { type: 'string', example: 'https://client.example.com/callback' },
                  client_id: { type: 'string', example: 'alethia_app_123...' },
                  client_secret: { type: 'string', example: 'alethia_sec_123...' },
                  code_verifier: { type: 'string', example: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' },
                  refresh_token: { type: 'string', example: 'rt_123...' },
                  scope: { type: 'string', example: 'openid profile email' },
                },
              },
            },
          },
        },
        responses: {
          '200': {
            description: 'Token response with access_token, id_token, and optional refresh_token',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    access_token: { type: 'string', example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6ImF0K2p3dCJ9...' },
                    token_type: { type: 'string', example: 'Bearer' },
                    expires_in: { type: 'integer', example: 900 },
                    refresh_token: { type: 'string', example: 'rt_123...' },
                    id_token: { type: 'string', example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...' },
                    scope: { type: 'string', example: 'openid profile email' },
                  },
                },
              },
            },
          },
          '400': {
            description: 'OAuth error response per RFC 6749 Section 5.2',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    error: {
                      type: 'string',
                      enum: [
                        'invalid_request',
                        'invalid_client',
                        'invalid_grant',
                        'unauthorized_client',
                        'unsupported_grant_type',
                        'invalid_scope',
                      ],
                    },
                    error_description: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/oauth/revoke': {
      post: {
        summary: 'ALE-BE-058: OAuth 2.0 Token Revocation (RFC 7009)',
        description:
          'Revokes an active refresh token and cascades revocation to its entire family. Returns 200 OK for unknown or expired tokens without leaking status.',
        parameters: [
          {
            name: 'Authorization',
            in: 'header',
            required: false,
            schema: { type: 'string', example: 'Basic Y2xpZW50X2lkOmNsaWVudF9zZWNyZXQ=' },
            description: 'HTTP Basic authentication containing client credentials',
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/x-www-form-urlencoded': {
              schema: {
                type: 'object',
                required: ['token'],
                properties: {
                  token: { type: 'string', description: 'The token to revoke' },
                  token_type_hint: {
                    type: 'string',
                    enum: ['refresh_token', 'access_token'],
                    description: 'Optional hint about the token type',
                  },
                  client_id: { type: 'string', description: 'Client ID (if not using Basic auth)' },
                  client_secret: {
                    type: 'string',
                    description: 'Client Secret (if confidential client and not using Basic auth)',
                  },
                },
              },
            },
            'application/json': {
              schema: {
                type: 'object',
                required: ['token'],
                properties: {
                  token: { type: 'string', description: 'The token to revoke' },
                  token_type_hint: {
                    type: 'string',
                    enum: ['refresh_token', 'access_token'],
                    description: 'Optional hint about the token type',
                  },
                  client_id: { type: 'string', description: 'Client ID (if not using Basic auth)' },
                  client_secret: {
                    type: 'string',
                    description: 'Client Secret (if confidential client and not using Basic auth)',
                  },
                },
              },
            },
          },
        },
        responses: {
          '200': {
            description: 'Token successfully revoked or nonexistent',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                  },
                },
              },
            },
          },
          '400': { description: 'Bad request (missing token parameter)' },
          '401': { description: 'Invalid client credentials' },
          '403': { description: 'Unauthorized client (token issued to different client)' },
        },
      },
    },
    '/oauth/userinfo': {
      get: {
        summary: 'ALE-BE-046: OpenID Connect UserInfo endpoint',
        description: 'Returns claims about the authenticated user based on the scopes granted to the access token.',
        parameters: [
          {
            name: 'Authorization',
            in: 'header',
            required: true,
            schema: { type: 'string', example: 'Bearer eyJhbGciOiJSUzI1NiIs...' },
            description: 'Bearer access token issued by Alethia',
          },
        ],
        responses: {
          '200': {
            description: 'OIDC UserInfo claims',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['sub'],
                  properties: {
                    sub: { type: 'string', example: '672b1234567890abcdef1234' },
                    name: { type: 'string', example: 'Faizan Khan' },
                    given_name: { type: 'string', example: 'Faizan' },
                    family_name: { type: 'string', example: 'Khan' },
                    preferred_username: { type: 'string', example: 'faizan' },
                    picture: { type: 'string', example: 'https://example.com/avatar.png' },
                    email: { type: 'string', example: 'faizan@example.com' },
                    email_verified: { type: 'boolean', example: true },
                  },
                },
              },
            },
          },
          '401': {
            description: 'Unauthorized - invalid, missing, or expired access token',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    error: { type: 'string', example: 'invalid_token' },
                    error_description: { type: 'string', example: 'Invalid or expired access token' },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/oidc/logout': {
      get: {
        summary: 'ALE-BE-059: OpenID Connect RP-Initiated Logout (GET)',
        description:
          'Terminates user session, cascades revocation to tokens, and redirects user-agent to registered post_logout_redirect_uri.',
        parameters: [
          {
            name: 'id_token_hint',
            in: 'query',
            schema: { type: 'string' },
            description: 'ID Token previously issued by Alethia',
          },
          {
            name: 'post_logout_redirect_uri',
            in: 'query',
            schema: { type: 'string' },
            description: 'Registered application redirect URI',
          },
          {
            name: 'state',
            in: 'query',
            schema: { type: 'string' },
            description: 'Opaque client state passed back on redirect',
          },
          {
            name: 'client_id',
            in: 'query',
            schema: { type: 'string' },
            description: 'OAuth client identifier',
          },
        ],
        responses: {
          '200': { description: 'Logged out successfully' },
          '302': { description: 'Redirect to validated post_logout_redirect_uri' },
          '400': { description: 'Invalid request or unregistered post_logout_redirect_uri' },
        },
      },
      post: {
        summary: 'ALE-BE-059: OpenID Connect RP-Initiated Logout (POST)',
        description:
          'Terminates user session, cascades revocation to tokens, and redirects user-agent to registered post_logout_redirect_uri.',
        parameters: [
          { name: 'id_token_hint', in: 'query', schema: { type: 'string' } },
          { name: 'post_logout_redirect_uri', in: 'query', schema: { type: 'string' } },
          { name: 'state', in: 'query', schema: { type: 'string' } },
          { name: 'client_id', in: 'query', schema: { type: 'string' } },
        ],
        requestBody: {
          content: {
            'application/x-www-form-urlencoded': {
              schema: {
                type: 'object',
                properties: {
                  id_token_hint: { type: 'string' },
                  post_logout_redirect_uri: { type: 'string' },
                  state: { type: 'string' },
                  client_id: { type: 'string' },
                },
              },
            },
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  id_token_hint: { type: 'string' },
                  post_logout_redirect_uri: { type: 'string' },
                  state: { type: 'string' },
                  client_id: { type: 'string' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Logged out successfully' },
          '302': { description: 'Redirect to validated post_logout_redirect_uri' },
          '400': { description: 'Invalid request or unregistered post_logout_redirect_uri' },
        },
      },
    },
    '/api/v1/oauth/transactions/{transactionId}': {
      get: {
        summary: 'ALE-FE-015: Retrieve safe transaction details for hosted authorization page',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Unique authorization transaction ID',
          },
        ],
        responses: {
          '200': { description: 'Safe transaction metadata returned successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/oauth/transactions/{transactionId}/authenticate': {
      post: {
        summary: 'ALE-FE-016: Authenticate user credentials within hosted authorization transaction',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Unique authorization transaction ID',
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['email', 'password'],
                properties: {
                  email: { type: 'string', format: 'email' },
                  password: { type: 'string' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'User authenticated and transaction authorized' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden if password auth is disabled or user suspended' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/oauth/transactions/{transactionId}/cancel': {
      post: {
        summary: 'ALE-FE-015: Cancel hosted authorization transaction',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Unique authorization transaction ID',
          },
        ],
        responses: {
          '200': { description: 'Authorization transaction cancelled' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/oauth/transactions/{transactionId}/continue': {
      post: {
        summary: 'ALE-BE-056 & ALE-FE-021: Complete authorization using authenticated Alethia SSO session',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Unique authorization transaction ID',
          },
        ],
        responses: {
          '200': {
            description: 'Authorization continued via SSO; code minted and callback URL provided',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        code: { type: 'string' },
                        state: { type: 'string' },
                        redirectUri: { type: 'string' },
                        user: {
                          type: 'object',
                          properties: {
                            id: { type: 'string' },
                            email: { type: 'string' },
                            displayName: { type: 'string' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Cross-tenant access denied or unauthorized user' },
          '404': { $ref: '#/components/responses/NotFoundError' },
          '409': { description: 'Transaction already completed' },
        },
      },
    },
    '/api/v1/oauth/transactions/{transactionId}/complete': {
      post: {
        summary: 'ALE-BE-038: Complete authorized transaction and issue authorization code',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Unique authorization transaction ID',
          },
        ],
        responses: {
          '200': {
            description: 'Authorization code generated and safe callback URL provided',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        code: { type: 'string', example: 'ac_AbCdEf1234...' },
                        redirectUri: {
                          type: 'string',
                          example: 'https://client.example.com/callback?code=ac_AbCdEf1234...&state=xyz',
                        },
                        state: { type: 'string', example: 'xyz' },
                      },
                    },
                  },
                },
              },
            },
          },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Forbidden if transaction cancelled' },
          '404': { $ref: '#/components/responses/NotFoundError' },
          '409': { description: 'Conflict if transaction already completed' },
        },
      },
    },
    '/api/v1/auth/google/authorize': {
      get: {
        summary: 'ALE-BE-032: Initiate Google OAuth 2.0 authorization transaction',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Application ID requesting authentication',
          },
          {
            name: 'redirectUri',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'Optional registered client application redirect URI',
          },
        ],
        responses: {
          '200': {
            description: 'Authorization URL and state parameter',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        authorizationUrl: { type: 'string' },
                        state: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          '302': { description: 'Redirect to Google OAuth consent screen' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Forbidden if Google authentication is disabled for application' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/auth/google/callback': {
      get: {
        summary: 'ALE-BE-032 & ALE-BE-033: Google OAuth 2.0 authorization code callback',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'code',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Google authorization code',
          },
          {
            name: 'state',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Cryptographically secure state token',
          },
        ],
        responses: {
          '200': {
            description: 'User authenticated successfully with established Alethia session',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        session: { type: 'object' },
                        user: { type: 'object' },
                        redirectUri: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          '302': { description: 'Redirect to registered application callback' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Forbidden if user account is deactivated or suspended' },
          '409': { description: 'Conflict if account exists with email and manual linking is required' },
        },
      },
    },
    '/api/v1/auth/github/authorize': {
      get: {
        summary: 'ALE-BE-034: Initiate GitHub OAuth authorization transaction',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Application ID requesting authentication',
          },
          {
            name: 'redirectUri',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'Optional registered client application redirect URI',
          },
        ],
        responses: {
          '200': {
            description: 'Authorization URL and state parameter',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        authorizationUrl: { type: 'string' },
                        state: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          '302': { description: 'Redirect to GitHub OAuth consent screen' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Forbidden if GitHub authentication is disabled for application' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/auth/github/callback': {
      get: {
        summary: 'ALE-BE-034: GitHub OAuth authorization code callback',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'code',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'GitHub authorization code',
          },
          {
            name: 'state',
            in: 'query',
            required: true,
            schema: { type: 'string' },
            description: 'Cryptographically secure state token',
          },
        ],
        responses: {
          '200': {
            description: 'User authenticated successfully with established Alethia session',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        session: { type: 'object' },
                        user: { type: 'object' },
                        redirectUri: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          '302': { description: 'Redirect to registered application callback' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '403': { description: 'Forbidden if user account is deactivated or suspended' },
          '409': { description: 'Conflict if account exists with email and manual linking is required' },
        },
      },
    },
    '/api/v1/organizations': {
      post: {
        summary: 'ALE-BE-020: Create a new organization with authenticated creator as owner',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name'],
                properties: {
                  name: { type: 'string', example: 'Acme Technologies' },
                  slug: { type: 'string', example: 'acme-technologies' },
                  description: { type: 'string', example: 'Acme development workspace' },
                },
              },
            },
          },
        },
        responses: {
          '201': {
            description: 'Organization created successfully',
          },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '409': { description: 'Organization slug conflict' },
        },
      },
      get: {
        summary: 'ALE-BE-021: List organizations accessible to the authenticated user',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'List of accessible organizations',
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
        },
      },
    },
    '/api/v1/organizations/{idOrSlug}': {
      get: {
        summary: 'ALE-BE-021: Retrieve single organization (enforces tenant isolation)',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'idOrSlug',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Organization ID or URL-safe slug',
          },
        ],
        responses: {
          '200': { description: 'Organization details' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Cross-tenant access forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      patch: {
        summary: 'ALE-BE-021: Update organization details (restricted to OWNER and ADMIN)',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'idOrSlug',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  name: { type: 'string' },
                  description: { type: 'string' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Organization updated successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Insufficient permissions' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      delete: {
        summary: 'ALE-BE-021: Deactivate organization (restricted strictly to OWNER)',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'idOrSlug',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Organization deactivated successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Only owner can deactivate' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/organizations/{organizationId}/members': {
      get: {
        summary: 'ALE-BE-023: List members of an organization with safe profile details',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Organization ID or URL-safe slug',
          },
        ],
        responses: {
          '200': { description: 'List of organization members' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden if not an organization member' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      post: {
        summary: 'ALE-BE-023: Add an existing Alethia user to an organization',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['email', 'role'],
                properties: {
                  email: { type: 'string', format: 'email', example: 'developer@example.com' },
                  role: { type: 'string', enum: ['ADMIN', 'DEVELOPER', 'VIEWER'], example: 'DEVELOPER' },
                },
              },
            },
          },
        },
        responses: {
          '201': { description: 'Member added successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden if insufficient permissions' },
          '404': { description: 'User or Organization not found' },
          '409': { description: 'User is already a member' },
        },
      },
    },
    '/api/v1/organizations/{organizationId}/members/{memberId}': {
      patch: {
        summary: 'ALE-BE-023: Change member role (OWNER and ADMIN only, owner cannot be modified)',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'memberId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['role'],
                properties: {
                  role: { type: 'string', enum: ['ADMIN', 'DEVELOPER', 'VIEWER'] },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Member role updated successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      delete: {
        summary: 'ALE-BE-023: Remove member from organization (owner cannot be removed)',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'memberId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Member removed successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/organizations/{organizationId}/audit-logs': {
      get: {
        summary: 'ALE-BE-064: Get Organization Audit Logs',
        description: 'Retrieve paginated and filtered security and administrative audit events for an organization.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Organization ID or slug',
          },
          { name: 'applicationId', in: 'query', schema: { type: 'string' } },
          { name: 'userId', in: 'query', schema: { type: 'string' } },
          { name: 'event', in: 'query', schema: { type: 'string' } },
          { name: 'category', in: 'query', schema: { type: 'string' } },
          { name: 'severity', in: 'query', schema: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] } },
          { name: 'status', in: 'query', schema: { type: 'string', enum: ['SUCCESS', 'FAILURE'] } },
          { name: 'startDate', in: 'query', schema: { type: 'string', format: 'date-time' } },
          { name: 'endDate', in: 'query', schema: { type: 'string', format: 'date-time' } },
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1 } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 25, maximum: 100 } },
        ],
        responses: {
          '200': {
            description: 'Organization audit logs retrieved successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          id: { type: 'string' },
                          eventId: { type: 'string' },
                          event: { type: 'string' },
                          category: { type: 'string' },
                          severity: { type: 'string' },
                          status: { type: 'string' },
                          userId: { type: 'string' },
                          organizationId: { type: 'string' },
                          applicationId: { type: 'string' },
                          sessionId: { type: 'string' },
                          ipAddress: { type: 'string' },
                          userAgent: { type: 'string' },
                          metadata: { type: 'object' },
                          createdAt: { type: 'string', format: 'date-time' },
                        },
                      },
                    },
                    pagination: {
                      type: 'object',
                      properties: {
                        page: { type: 'integer' },
                        limit: { type: 'integer' },
                        total: { type: 'integer' },
                        totalPages: { type: 'integer' },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden - User does not belong to organization' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/organizations/{organizationId}/applications': {
      get: {
        summary: 'ALE-BE-025: List applications for an organization',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Applications retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      post: {
        summary: 'ALE-BE-024: Create a new application in organization',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'organizationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name'],
                properties: {
                  name: { type: 'string', minLength: 2, maxLength: 100 },
                  description: { type: 'string', maxLength: 500 },
                  authMethods: {
                    type: 'array',
                    items: { type: 'string', enum: ['PASSWORD', 'GOOGLE', 'GITHUB'] },
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': { description: 'Application created successfully with one-time credentials' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}': {
      get: {
        summary: 'ALE-BE-025: Get application details',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Application details retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      patch: {
        summary: 'ALE-BE-025: Update application mutable properties',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  name: { type: 'string', minLength: 2, maxLength: 100 },
                  description: { type: 'string', maxLength: 500 },
                  authMethods: {
                    type: 'array',
                    items: { type: 'string', enum: ['PASSWORD', 'GOOGLE', 'GITHUB'] },
                  },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Application updated successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      delete: {
        summary: 'ALE-BE-025: Soft delete / deactivate application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Application deactivated successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/users': {
      get: {
        summary: 'ALE-BE-062: Application User Discovery',
        description: 'Retrieves canonical users who have accessed the application. Requires organization admin or developer permissions.',
        security: [{ bearerAuth: [] }, { cookieAuth: [] }],
        parameters: [
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'Application identifier',
          },
          {
            name: 'page',
            in: 'query',
            schema: { type: 'integer', default: 1 },
          },
          {
            name: 'limit',
            in: 'query',
            schema: { type: 'integer', default: 20 },
          },
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
        ],
        responses: {
          '200': {
            description: 'Application users retrieved successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          userId: { type: 'string' },
                          email: { type: 'string' },
                          displayName: { type: 'string' },
                          status: { type: 'string' },
                          firstLoginAt: { type: 'string', format: 'date-time' },
                          lastLoginAt: { type: 'string', format: 'date-time' },
                          activeSessionCount: { type: 'integer' },
                        },
                      },
                    },
                    pagination: {
                      type: 'object',
                      properties: {
                        page: { type: 'integer', example: 1 },
                        limit: { type: 'integer', example: 20 },
                        total: { type: 'integer', example: 1 },
                        totalPages: { type: 'integer', example: 1 },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden - User does not belong to application organization' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/credentials/rotate': {
      post: {
        summary: 'ALE-BE-070: Rotate Application Client Secret',
        description: 'Generates a new client secret, updates Argon2id hash, and returns plaintext secret strictly once.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': {
            description: 'Client secret rotated successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    message: { type: 'string' },
                    data: {
                      type: 'object',
                      properties: {
                        clientSecret: { type: 'string', example: 'alethia_sec_abcdef1234567890...' },
                        rotatedAt: { type: 'string', format: 'date-time' },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden - Requires OWNER or ADMIN role' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/integration': {
      get: {
        summary: 'ALE-BE-071: Get Application Integration Metadata',
        description: 'Returns safe OAuth 2.0 and OpenID Connect endpoint URLs and metadata without exposing secrets.',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': {
            description: 'Integration metadata retrieved successfully',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', example: 'success' },
                    data: {
                      type: 'object',
                      properties: {
                        applicationId: { type: 'string' },
                        clientId: { type: 'string' },
                        issuer: { type: 'string' },
                        authorizationEndpoint: { type: 'string' },
                        tokenEndpoint: { type: 'string' },
                        userinfoEndpoint: { type: 'string' },
                        revocationEndpoint: { type: 'string' },
                        jwksEndpoint: { type: 'string' },
                        discoveryEndpoint: { type: 'string' },
                        redirectUris: { type: 'array', items: { type: 'string' } },
                        allowedOrigins: { type: 'array', items: { type: 'string' } },
                        authMethods: { type: 'array', items: { type: 'string' } },
                      },
                    },
                  },
                },
              },
            },
          },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/redirect-uris': {
      get: {
        summary: 'ALE-BE-026: List registered redirect URIs for application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Redirect URIs retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      post: {
        summary: 'ALE-BE-026: Register a redirect URI for an application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['uri'],
                properties: {
                  uri: {
                    type: 'string',
                    format: 'uri',
                    example: 'https://app.example.com/oauth/callback',
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': { description: 'Redirect URI registered successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
          '409': { $ref: '#/components/responses/ConflictError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/redirect-uris/{redirectUriId}': {
      delete: {
        summary: 'ALE-BE-026: Remove a redirect URI from application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'redirectUriId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Redirect URI removed successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/allowed-origins': {
      get: {
        summary: 'ALE-BE-027: List registered allowed origins for application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Allowed origins retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      post: {
        summary: 'ALE-BE-027: Register an allowed origin for an application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['origin'],
                properties: {
                  origin: {
                    type: 'string',
                    example: 'https://app.example.com',
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': { description: 'Allowed origin registered successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
          '409': { $ref: '#/components/responses/ConflictError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/allowed-origins/{originId}': {
      delete: {
        summary: 'ALE-BE-027: Remove an allowed origin from application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'originId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Allowed origin removed successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/authentication': {
      get: {
        summary: 'ALE-BE-028: Get application authentication methods configuration',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Authentication methods configuration retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      patch: {
        summary: 'ALE-BE-028: Update application authentication methods configuration',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  password: { type: 'boolean' },
                  google: { type: 'boolean' },
                  github: { type: 'boolean' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Authentication methods updated successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/providers': {
      get: {
        summary: 'ALE-BE-031: List OAuth provider configurations for application',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '200': { description: 'Provider configurations retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
    '/api/v1/applications/{applicationId}/providers/{provider}': {
      get: {
        summary: 'ALE-BE-031: Get single OAuth provider configuration metadata',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'provider',
            in: 'path',
            required: true,
            schema: { type: 'string', example: 'GOOGLE' },
          },
        ],
        responses: {
          '200': { description: 'Provider configuration metadata retrieved successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      put: {
        summary: 'ALE-BE-031: Create or update OAuth provider configuration',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'provider',
            in: 'path',
            required: true,
            schema: { type: 'string', example: 'GOOGLE' },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  clientId: { type: 'string', example: '123456789.apps.googleusercontent.com' },
                  clientSecret: { type: 'string', example: 'GOCSPX-secret123' },
                  scopes: { type: 'array', items: { type: 'string' }, example: ['openid', 'email', 'profile'] },
                  enabled: { type: 'boolean', example: true },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Provider configuration saved successfully' },
          '400': { $ref: '#/components/responses/ValidationError' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
      delete: {
        summary: 'ALE-BE-031: Delete OAuth provider configuration',
        parameters: [
          { $ref: '#/components/parameters/urcHeader' },
          { $ref: '#/components/parameters/uniqueReferenceCodeHeader' },
          { $ref: '#/components/parameters/clientTimestampHeader' },
          {
            name: 'applicationId',
            in: 'path',
            required: true,
            schema: { type: 'string' },
          },
          {
            name: 'provider',
            in: 'path',
            required: true,
            schema: { type: 'string', example: 'GOOGLE' },
          },
        ],
        responses: {
          '200': { description: 'Provider configuration deleted successfully' },
          '401': { $ref: '#/components/responses/AuthenticationError' },
          '403': { description: 'Forbidden' },
          '404': { $ref: '#/components/responses/NotFoundError' },
        },
      },
    },
  },
  components: {
    parameters: {
      urcHeader: {
        name: 'urc',
        in: 'header',
        required: true,
        schema: { type: 'string', format: 'uuid' },
        description: 'Unique reference code (UUID-v4) for distributed request tracing',
      },
      uniqueReferenceCodeHeader: {
        name: 'unique-reference-code',
        in: 'header',
        required: true,
        schema: { type: 'string', format: 'uuid' },
        description: 'Must match header urc identically',
      },
      clientTimestampHeader: {
        name: 'clientTimestamp',
        in: 'header',
        required: true,
        schema: { type: 'string', example: '1710532800000' },
        description: '13-digit Unix millisecond client timestamp',
      },
    },
    responses: {
      BadRequestError: {
        description: 'Invalid request or validation failure',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: {
                  type: 'object',
                  properties: {
                    code: { type: 'string', example: 'VALIDATION_ERROR' },
                    message: { type: 'string', example: 'Validation failed' },
                    requestId: { type: 'string' },
                    details: { type: 'array', items: { type: 'object' } },
                  },
                },
              },
            },
          },
        },
      },
      AuthenticationError: {
        description: 'Authentication failure or invalid credentials',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: {
                  type: 'object',
                  properties: {
                    code: { type: 'string', example: 'AUTHENTICATION_ERROR' },
                    message: { type: 'string', example: 'Invalid email or password' },
                    requestId: { type: 'string' },
                    details: { type: 'object', nullable: true },
                  },
                },
              },
            },
          },
        },
      },
      AuthorizationError: {
        description: 'Authorization failure or inactive account',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: {
                  type: 'object',
                  properties: {
                    code: { type: 'string', example: 'AUTHORIZATION_ERROR' },
                    message: { type: 'string', example: 'Account is suspended' },
                    requestId: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
      ConflictError: {
        description: 'Resource conflict or duplicate entity',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: {
                  type: 'object',
                  properties: {
                    code: { type: 'string', example: 'CONFLICT' },
                    message: {
                      type: 'string',
                      example: 'A user with this email address already exists',
                    },
                    requestId: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
};

