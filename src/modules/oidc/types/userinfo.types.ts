export interface OidcPrincipal {
  userId: string;
  organizationId?: string;
  clientId: string;
  scopes: string[];
  issuer: string;
  audience: string;
  jti?: string;
}

export interface UserInfoClaims {
  sub: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  picture?: string;
  email?: string;
  email_verified?: boolean;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      oidcPrincipal?: OidcPrincipal;
    }
  }
}

