import { Router } from 'express';
import { loginHistoryController } from '../controllers/login-history.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

// Endpoint requires authentication (ALE-BE-060)
router.use(requireAuth);

router.get('/', (req, res, next) => loginHistoryController.getLoginHistory(req, res, next));

export { router as loginHistoryRoutes };

