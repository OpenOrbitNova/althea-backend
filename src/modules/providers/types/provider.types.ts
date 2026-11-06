/**
 * Identity provider types supported or extensible in Alethia.
 */
export type IdentityProviderType =
  | 'GOOGLE'
  | 'GITHUB'
  | 'MICROSOFT'
  | 'APPLE'
  | 'DISCORD'
  | 'LINKEDIN'
  | 'GITLAB'
  | 'TWITTER'
  | 'OKTA'
  | 'AUTH0'
  | 'OIDC'
  | (string & {});

/**
 * Context provided to generate the external authorization URL.
 */
export interface ProviderAuthorizationContext {
  clientId: string;
  redirectUri: string;
  state: string;
  scopes?: string[];
  nonce?: string;
  additionalParams?: Record<string, string>;
}

/**
 * Context provided to exchange an external authorization code for tokens.
 */
export interface ProviderCodeExchangeContext {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  code: string;
  codeVerifier?: string;
  additionalParams?: Record<string, string>;
}

/**
 * Normalized token response received from an external identity provider.
 */
export interface ProviderTokenResponse {
  accessToken: string;
  tokenType?: string;
  expiresIn?: number;
  refreshToken?: string;
  idToken?: string;
  scope?: string;
  rawTokenResponse?: unknown;
}

/**
 * Context provided to fetch the authenticated user's external profile.
 */
export interface ProviderProfileContext {
  accessToken: string;
  idToken?: string;
  tokenResponse?: ProviderTokenResponse;
}

/**
 * Common request metadata context for audit logging and tracing.
 */
export interface RequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  applicationId?: unknown;
  organizationId?: unknown;
}

