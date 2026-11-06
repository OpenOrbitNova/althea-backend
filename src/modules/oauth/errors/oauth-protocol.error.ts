import { AppError } from '../../../shared/errors';

export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'invalid_scope'
  | 'invalid_token'
  | 'insufficient_scope'
  | 'invalid_request_uri';

export class OAuthProtocolError extends AppError {
  public readonly oauthError: OAuthErrorCode;
  public readonly errorDescription: string;

  constructor(
    oauthError: OAuthErrorCode,
    errorDescription: string,
    statusCode: number = 400,
  ) {
    super(errorDescription, statusCode, oauthError.toUpperCase());
    this.name = 'OAuthProtocolError';
    this.oauthError = oauthError;
    this.errorDescription = errorDescription;
  }
}

