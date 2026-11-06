import { Router } from 'express';
import { userInfoController } from '../controllers/userinfo.controller';
import { authenticateAccessToken } from '../middleware/access-token-authentication.middleware';

const router = Router();

// OpenID Connect UserInfo Endpoint (ALE-BE-046)
router.get('/userinfo', authenticateAccessToken, (req, res) =>
  userInfoController.getUserInfo(req, res),
);
router.post('/userinfo', authenticateAccessToken, (req, res) =>
  userInfoController.getUserInfo(req, res),
);

export { router as oidcRoutes };

