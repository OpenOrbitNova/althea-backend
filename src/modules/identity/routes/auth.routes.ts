import { Router } from 'express';
import { authController } from '../controllers/auth.controller';
import { googleAuthController } from '../controllers/google-auth.controller';
import { githubAuthController } from '../controllers/github-auth.controller';
import { requireAuth, extractSessionId, authRateLimiter } from '../../../middleware';
import { Session } from '../../sessions/models';
import { AuthenticationError } from '../../../shared/errors';

const router = Router();

router.post('/register', authRateLimiter, (req, res, next) => authController.register(req, res, next));
router.post('/login', authRateLimiter, (req, res, next) => authController.login(req, res, next));
router.get('/me', requireAuth, (req, res) => authController.me(req, res));

// ALE-BE-057: Logout Current Session (idempotent, revokes session and refresh tokens)
router.post('/logout', async (req, res, next) => {
  try {
    const sessionId = extractSessionId(req);
    if (!sessionId) {
      throw new AuthenticationError('Authentication required');
    }
    const session = await Session.findOne({ sessionId });
    if (!session) {
      throw new AuthenticationError('Invalid or expired session');
    }
    req.session = session;
    req.userId = session.userId.toString();
    await authController.logout(req, res, next);
  } catch (error) {
    next(error);
  }
});

// Google Authentication routes (ALE-BE-032 & ALE-BE-033)
router.get('/google', (req, res, next) => googleAuthController.authorize(req, res, next));
router.get('/google/authorize', (req, res, next) => googleAuthController.authorize(req, res, next));
router.post('/google/authorize', (req, res, next) => googleAuthController.authorize(req, res, next));
router.get('/google/callback', (req, res, next) => googleAuthController.callback(req, res, next));

// GitHub Authentication routes (ALE-BE-034)
router.get('/github', (req, res, next) => githubAuthController.authorize(req, res, next));
router.get('/github/authorize', (req, res, next) => githubAuthController.authorize(req, res, next));
router.post('/github/authorize', (req, res, next) => githubAuthController.authorize(req, res, next));
router.get('/github/callback', (req, res, next) => githubAuthController.callback(req, res, next));

export { router as authRoutes };
