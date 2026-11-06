import { Router } from 'express';
import { oauthController } from '../controllers/oauth.controller';

const router = Router();

// OAuth 2.0 / OIDC Authorization Endpoint (ALE-BE-036)
router.get('/authorize', (req, res, next) => oauthController.authorize(req, res, next));
router.post('/authorize', (req, res, next) => oauthController.authorize(req, res, next));

// Hosted Authorization Transaction Endpoints (ALE-FE-015, ALE-FE-016, ALE-FE-017)
router.get('/transactions/:transactionId', (req, res, next) =>
  oauthController.getTransactionDetails(req, res, next),
);
router.post('/transactions/:transactionId/authenticate', (req, res, next) =>
  oauthController.authenticateHostedTransaction(req, res, next),
);
router.post('/transactions/:transactionId/complete', (req, res, next) =>
  oauthController.completeAuthorization(req, res, next),
);
router.post('/transactions/:transactionId/cancel', (req, res, next) =>
  oauthController.cancelHostedTransaction(req, res, next),
);

export { router as oauthRoutes };

