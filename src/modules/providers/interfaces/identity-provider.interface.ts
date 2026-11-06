import {
  IdentityProviderType,
  ProviderAuthorizationContext,
  ProviderCodeExchangeContext,
  ProviderProfileContext,
  ProviderTokenResponse,
} from '../types/provider.types';
import { ExternalIdentityProfile } from '../types/external-identity.types';

/**
 * Common IdentityProvider contract that every external authentication provider
 * (Google, GitHub, Microsoft, Apple, OIDC, etc.) must implement.
 *
 * Encapsulates provider-specific URL construction, code exchange, profile retrieval,
 * and data normalization away from the core authentication engine.
 */
export interface IdentityProvider {
  /**
   * Stable provider identifier (e.g. 'GOOGLE', 'GITHUB').
   */
  readonly type: IdentityProviderType;

  /**
   * Generates the provider authorization URL to initiate user federation.
   */
  getAuthorizationUrl(context: ProviderAuthorizationContext): Promise<string>;

  /**
   * Exchanges an authorization code received in the redirect callback for provider tokens.
   */
  exchangeCode(context: ProviderCodeExchangeContext): Promise<ProviderTokenResponse>;

  /**
   * Retrieves and normalizes the external user's profile information.
   */
  getUserProfile(context: ProviderProfileContext): Promise<ExternalIdentityProfile>;
}

