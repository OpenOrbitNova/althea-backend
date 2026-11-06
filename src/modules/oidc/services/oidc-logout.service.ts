import { Types } from 'mongoose';
import { Application } from '../../applications/models';
import { ApplicationRedirectUri } from '../../applications/models/redirect-uri.model';
import { validateAndNormalizeRedirectUri } from '../../applications/validators/redirect-uri.validator';
import { idTokenService, DecodedIdToken } from '../../oauth/services/id-token.service';
import { authService } from '../../identity/services/auth.service';
import { Session } from '../../sessions/models';
import { OAuthProtocolError } from '../../oauth/errors/oauth-protocol.error';
import { ValidationError } from '../../../shared/errors';
import { getLogger } from '../../../config';
import { RequestContext } from '../../providers/types';

export interface OidcLogoutParams {
  id_token_hint?: string;
  post_logout_redirect_uri?: string;
  state?: string;
  client_id?: string;
  sessionId?: string;
}

export interface OidcLogoutResult {
  redirectUrl: string | null;
  loggedOut: boolean;
}

export class OidcLogoutService {
  /**
   * ALE-BE-059: OpenID Connect RP-Initiated Logout 1.0
   * Validates id_token_hint, prevents open redirect attacks by strictly verifying
   * post_logout_redirect_uri against registered application URIs, and terminates sessions.
   */
  async logout(params: OidcLogoutParams, ctx: RequestContext = {}): Promise<OidcLogoutResult> {
    const logger = getLogger();

    let decodedHint: DecodedIdToken | undefined;
    let hintSub: string | undefined;
    let hintAud: string | undefined;

    // 1. Validate id_token_hint if present (OIDC RP-Initiated Logout Section 2)
    if (params.id_token_hint) {
      try {
        decodedHint = await idTokenService.verifyIdToken(params.id_token_hint, undefined, {
          clockTolerance: 86400, // Allow recently expired ID token for logout hint
        });
        hintSub = decodedHint.sub;
        hintAud = decodedHint.aud;
      } catch (err: unknown) {
        logger.warn({ err }, '[OidcLogoutService] Invalid id_token_hint');
        throw new OAuthProtocolError('invalid_request', 'Invalid id_token_hint', 400);
      }
    }

    // 2. Identify client application
    const clientId = hintAud || params.client_id;
    let app = null;
    if (clientId) {
      app = await Application.findOne({ clientId });
    }

    // 3. Strict Open Redirect Protection
    let targetRedirectUri: string | null = null;
    if (params.post_logout_redirect_uri) {
      // Must have identified client to validate registered URIs
      if (!clientId || !app) {
        logger.warn('[OidcLogoutService] post_logout_redirect_uri provided without valid client');
        throw new OAuthProtocolError(
          'invalid_request',
          'client_id or id_token_hint is required when post_logout_redirect_uri is provided',
          400,
        );
      }

      if (app.status !== 'ACTIVE') {
        logger.warn({ clientId }, '[OidcLogoutService] Client application is not active');
        throw new OAuthProtocolError('invalid_client', 'Client application not found or inactive', 400);
      }

      // Reject fragment identifiers
      if (params.post_logout_redirect_uri.includes('#')) {
        logger.warn('[OidcLogoutService] post_logout_redirect_uri contains fragment');
        throw new OAuthProtocolError(
          'invalid_request',
          'post_logout_redirect_uri must not contain a fragment identifier',
          400,
        );
      }

      // Validate URI structure and scheme
      let normalizedUri: string;
      try {
        normalizedUri = validateAndNormalizeRedirectUri(params.post_logout_redirect_uri);
      } catch (err: unknown) {
        const msg = err instanceof ValidationError ? err.message : 'Invalid post_logout_redirect_uri';
        logger.warn({ err }, '[OidcLogoutService] Invalid post_logout_redirect_uri format');
        throw new OAuthProtocolError('invalid_request', msg, 400);
      }

      // Enforce strict registration check against registered application URIs
      const isRegistered = await ApplicationRedirectUri.findOne({
        applicationId: app._id,
        uri: normalizedUri,
      });

      if (!isRegistered) {
        logger.warn(
          { clientId, uri: normalizedUri },
          '[OidcLogoutService] SECURITY ALERT: Unregistered post_logout_redirect_uri rejected',
        );
        throw new OAuthProtocolError(
          'invalid_request_uri',
          'post_logout_redirect_uri is not registered for this application',
          400,
        );
      }

      targetRedirectUri = normalizedUri;
    }

    // 4. Session and refresh token invalidation
    if (params.sessionId) {
      await authService.logout(params.sessionId, hintSub, ctx);
    } else if (hintSub) {
      // Find active sessions for this user & client
      const filter: Record<string, unknown> = {
        userId: new Types.ObjectId(hintSub),
        status: 'ACTIVE',
      };
      if (app) {
        filter.applicationId = app._id;
      }
      const activeSessions = await Session.find(filter);
      for (const s of activeSessions) {
        await authService.logout(s.sessionId, hintSub, ctx);
      }
    }

    // 5. Construct redirect URL if validated
    let redirectUrl: string | null = null;
    if (targetRedirectUri) {
      const url = new URL(targetRedirectUri);
      if (params.state) {
        url.searchParams.set('state', params.state);
      }
      redirectUrl = url.toString();
    }

    return {
      redirectUrl,
      loggedOut: true,
    };
  }
}

export const oidcLogoutService = new OidcLogoutService();

