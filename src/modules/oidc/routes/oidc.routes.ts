import { Router } from 'express';
import { userInfoController } from '../controllers/userinfo.controller';
import { oidcLogoutController } from '../controllers/oidc-logout.controller';
import { authenticateAccessToken } from '../middleware/access-token-authentication.middleware';

const router = Router();

// OpenID Connect UserInfo Endpoint (ALE-BE-046)
router.get('/userinfo', authenticateAccessToken, (req, res) =>
  userInfoController.getUserInfo(req, res),
);
router.post('/userinfo', authenticateAccessToken, (req, res) =>
  userInfoController.getUserInfo(req, res),
);

// OpenID Connect RP-Initiated Logout 1.0 (ALE-BE-059)
router.get('/logout', (req, res, next) =>
  oidcLogoutController.logout(req, res, next),
);
router.post('/logout', (req, res, next) =>
  oidcLogoutController.logout(req, res, next),
);

export { router as oidcRoutes };

