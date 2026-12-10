import { IUser } from '../../identity/models/user.model';
import { UserInfoClaims } from '../types/userinfo.types';

export class ClaimService {
  /**
   * ALE-BE-046: Evaluates granted scopes and constructs standard OIDC claims.
   *
   * Rules:
   * - 'sub' is always present and identifies the authenticated user.
   * - 'profile' scope exposes: name, given_name, family_name, preferred_username, picture.
   * - 'email' scope exposes: email, email_verified.
   * - Missing optional fields are omitted rather than set to null or misleading empty values.
   * - Unauthorized scopes never leak claims.
   */
  buildClaims(user: IUser, scopes: string[]): UserInfoClaims {
    const claims: UserInfoClaims = {
      sub: user._id.toString(),
    };

    const grantedScopes = new Set(scopes || []);

    // 1. Profile Scope Claims
    if (grantedScopes.has('profile')) {
      const displayName =
        user.displayName?.trim() ||
        [user.firstName, user.lastName].filter(Boolean).map((s) => s?.trim()).join(' ') ||
        undefined;

      if (displayName) {
        claims.name = displayName;
      }

      if (user.firstName?.trim()) {
        claims.given_name = user.firstName.trim();
      }

      if (user.lastName?.trim()) {
        claims.family_name = user.lastName.trim();
      }

      const preferredUsername = user.username?.trim() || user.email?.trim();
      if (preferredUsername) {
        claims.preferred_username = preferredUsername;
      }

      if (user.avatarUrl?.trim()) {
        claims.picture = user.avatarUrl.trim();
      }
    }

    // 2. Email Scope Claims
    if (grantedScopes.has('email')) {
      if (user.email?.trim()) {
        claims.email = user.email.trim();
        claims.email_verified = Boolean(user.emailVerified);
      }
    }

    return claims;
  }
}

export const claimService = new ClaimService();

