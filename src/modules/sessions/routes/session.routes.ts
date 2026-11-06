import { Router } from 'express';
import { requireAuth } from '../../../middleware/auth.middleware';
import { sessionController } from '../controllers/session.controller';

const router = Router();

// All session management routes require authenticated principal (Rule 4 & ALE-BE-052)
router.use(requireAuth);

router.get('/', (req, res, next) => sessionController.listSessions(req, res).catch(next));
router.delete('/:sessionId', (req, res, next) => sessionController.revokeSession(req, res).catch(next));
router.post('/revoke-all', (req, res, next) => sessionController.revokeAllSessions(req, res).catch(next));

export { router as sessionRoutes };

