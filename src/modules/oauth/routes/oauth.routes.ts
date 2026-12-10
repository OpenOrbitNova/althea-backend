import { Router } from 'express';
import { oauthController } from '../controllers/oauth.controller';
import { tokenController } from '../controllers/token.controller';
import { revocationController } from '../controllers/revocation.controller';
import { oidcRoutes } from '../../oidc/routes/oidc.routes';
import { oauthRateLimiter } from '../../../middleware';

const router = Router();

// OAuth 2.0 / OIDC Authorization Endpoint (ALE-BE-036)
router.get('/authorize', oauthRateLimiter, (req, res, next) => oauthController.authorize(req, res, next));
router.post('/authorize', oauthRateLimiter, (req, res, next) => oauthController.authorize(req, res, next));

// OAuth 2.0 / OIDC Token Endpoint (ALE-BE-039)
router.post('/token', oauthRateLimiter, (req, res, next) => tokenController.exchange(req, res, next));

// OAuth 2.0 Token Revocation Endpoint (ALE-BE-058 / RFC 7009)
router.post('/revoke', oauthRateLimiter, (req, res, next) => revocationController.revoke(req, res, next));

// OpenID Connect Endpoints (UserInfo ALE-BE-046 & RP-Initiated Logout ALE-BE-059)
router.use('/', oidcRoutes);

// Hosted Authorization Transaction Endpoints (ALE-FE-015, ALE-FE-016, ALE-FE-017, ALE-BE-056, ALE-FE-021)
router.get('/client-info', (req, res, next) => oauthController.getClientInfo(req, res, next));
router.get('/transactions/:transactionId', (req, res, next) =>
  oauthController.getTransactionDetails(req, res, next),
);
router.post('/transactions/:transactionId/authenticate', (req, res, next) =>
  oauthController.authenticateHostedTransaction(req, res, next),
);
router.post('/transactions/:transactionId/continue', (req, res, next) =>
  oauthController.continueHostedTransaction(req, res, next),
);
router.post('/transactions/:transactionId/consent', (req, res, next) =>
  oauthController.grantConsent(req, res, next),
);
router.post('/transactions/:transactionId/complete', (req, res, next) =>
  oauthController.completeAuthorization(req, res, next),
);
router.post('/transactions/:transactionId/cancel', (req, res, next) =>
  oauthController.cancelHostedTransaction(req, res, next),
);

export { router as oauthRoutes };

