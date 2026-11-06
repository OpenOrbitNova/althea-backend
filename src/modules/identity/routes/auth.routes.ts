import { Router } from 'express';
import { authController } from '../controllers/auth.controller';
import { googleAuthController } from '../controllers/google-auth.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

router.post('/register', (req, res, next) => authController.register(req, res, next));
router.post('/login', (req, res, next) => authController.login(req, res, next));
router.get('/me', requireAuth, (req, res) => authController.me(req, res));
router.post('/logout', requireAuth, (req, res, next) => authController.logout(req, res, next));

// Google Authentication routes (ALE-BE-032 & ALE-BE-033)
router.get('/google/authorize', (req, res, next) => googleAuthController.authorize(req, res, next));
router.post('/google/authorize', (req, res, next) => googleAuthController.authorize(req, res, next));
router.get('/google/callback', (req, res, next) => googleAuthController.callback(req, res, next));

export { router as authRoutes };
