import { IdentityProviderType } from './provider.types';

/**
 * Normalized profile representation produced by any external identity provider.
 * Core authentication services consume this structure rather than provider-specific payloads.
 *
 * A single Alethia user can have multiple linked external identities (e.g. Google and GitHub).
 */
export interface ExternalIdentityProfile {
  provider: IdentityProviderType;
  providerUserId: string;
  email?: string;
  emailVerified?: boolean;
  firstName?: string;
  lastName?: string;
  displayName?: string;
  username?: string;
  avatarUrl?: string;
  rawProfile?: unknown;
}

