import { Router } from 'express';
import { hostedLoginController } from '../controllers/hosted-login.controller';
import { authenticateApplicationToken } from '../../../middleware';

const router = Router();

// ALE-BE-087: Create hosted login session (authenticated via application access token)
router.post('/sessions', authenticateApplicationToken, (req, res, next) =>
  hostedLoginController.createSession(req, res, next),
);

// ALE-BE-089: Retrieve safe application configuration using bootstrap token
router.get('/config', (req, res, next) =>
  hostedLoginController.getConfig(req, res, next),
);

// ALE-BE-096: Complete hosted login (SSO or credentials)
router.post('/authorize', (req, res, next) =>
  hostedLoginController.authorize(req, res, next),
);

export { router as hostedLoginRoutes };

