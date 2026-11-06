import { JWK as JoseJWK } from 'jose';

export type KeyStatus = 'GENERATED' | 'ACTIVE' | 'RETIRING' | 'RETIRED';
export type KeyAlgorithm = 'RS256';
export type KeyType = 'RSA';

export interface PublicJWK extends JoseJWK {
  kty: 'RSA';
  use: 'sig';
  alg: 'RS256';
  kid: string;
  n: string;
  e: string;
}

export interface JWKSResponse {
  keys: PublicJWK[];
}

export interface SignOptions {
  typ?: string;
  issuer?: string;
  subject?: string;
  audience?: string | string[];
  expiresIn?: number; // seconds
}

export interface VerifyOptions {
  issuer?: string;
  audience?: string | string[];
  allowedAlgorithms?: string[];
  clockTolerance?: number; // seconds
}

export interface OidcDiscoveryConfiguration {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  revocation_endpoint?: string;
  end_session_endpoint?: string;
  jwks_uri: string;
  response_types_supported: string[];
  grant_types_supported: string[];
  subject_types_supported: string[];
  id_token_signing_alg_values_supported: string[];
  scopes_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  code_challenge_methods_supported: string[];
  claims_supported: string[];
}

