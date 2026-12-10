import { Types } from 'mongoose';
import { UserDocument } from '../../identity/models/user.model';

export interface TokenRequestParams {
  grant_type?: string;
  code?: string;
  redirect_uri?: string;
  client_id?: string;
  code_verifier?: string;
  refresh_token?: string;
  scope?: string;
  client_secret?: string;
}

export interface TokenResponseDto {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

export interface OAuthErrorResponse {
  error:
    | 'invalid_request'
    | 'invalid_client'
    | 'invalid_grant'
    | 'unauthorized_client'
    | 'unsupported_grant_type'
    | 'invalid_scope';
  error_description: string;
}

export interface GenerateAccessTokenParams {
  userId: Types.ObjectId | string;
  clientId: string;
  applicationId: Types.ObjectId | string;
  organizationId: Types.ObjectId | string;
  scopes: string[];
  clientSecret?: string;
  user?: {
    email?: string;
    displayName?: string;
    username?: string;
    firstName?: string;
    lastName?: string;
    avatarUrl?: string;
  };
  ttlSeconds?: number;
}

export interface GenerateIdTokenParams {
  user: UserDocument | any;
  clientId: string;
  clientSecret?: string;
  nonce?: string;
  scopes: string[];
  authTime?: Date | number;
  ttlSeconds?: number;
}
