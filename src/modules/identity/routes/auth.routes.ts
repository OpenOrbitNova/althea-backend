import { Router } from 'express';
import { authController } from '../controllers/auth.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

router.post('/register', (req, res, next) => authController.register(req, res, next));
router.post('/login', (req, res, next) => authController.login(req, res, next));
router.get('/me', requireAuth, (req, res) => authController.me(req, res));
router.post('/logout', requireAuth, (req, res, next) => authController.logout(req, res, next));

export { router as authRoutes };
