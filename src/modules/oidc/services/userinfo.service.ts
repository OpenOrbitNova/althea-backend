import { User } from '../../identity/models';
import { Application } from '../../applications/models';
import { claimService, ClaimService } from './claim.service';
import { OidcPrincipal, UserInfoClaims } from '../types/userinfo.types';
import { OAuthProtocolError } from '../../oauth/errors/oauth-protocol.error';
import { getLogger } from '../../../config';

export class UserInfoService {
  constructor(private readonly claims: ClaimService = claimService) {}

  /**
   * ALE-BE-046: Resolves user claims for an authenticated OIDC principal.
   * Enforces:
   * 1. User existence and ACTIVE account status.
   * 2. Application existence and ACTIVE status (application isolation).
   * 3. Granted scope filtering.
   */
  async getUserInfo(principal: OidcPrincipal): Promise<UserInfoClaims> {
    const logger = getLogger();

    // 1. Validate application / client bound to the token audience
    const application = await Application.findOne({ clientId: principal.clientId });
    if (!application) {
      logger.warn(
        { clientId: principal.clientId },
        '[UserInfoService] Application not found for token audience',
      );
      throw new OAuthProtocolError('invalid_token', 'Application associated with access token not found');
    }

    if (application.status !== 'ACTIVE') {
      logger.warn(
        { clientId: principal.clientId, status: application.status },
        '[UserInfoService] Application is inactive or deactivated',
      );
      throw new OAuthProtocolError('invalid_token', 'Application associated with access token is inactive');
    }

    // 2. Load user identity strictly using validated token subject (sub)
    const user = await User.findById(principal.userId);
    if (!user) {
      logger.warn(
        { userId: principal.userId },
        '[UserInfoService] User subject not found in database',
      );
      throw new OAuthProtocolError('invalid_token', 'Authenticated user account no longer exists');
    }

    // 3. User account status check
    if (user.status !== 'ACTIVE') {
      logger.warn(
        { userId: principal.userId, status: user.status },
        '[UserInfoService] User account is not active',
      );
      throw new OAuthProtocolError('invalid_token', `User account is ${user.status.toLowerCase()}`);
    }

    // 4. Construct claims strictly based on granted scopes
    return this.claims.buildClaims(user, principal.scopes);
  }
}

export const userInfoService = new UserInfoService();

