import { Router } from 'express';
import { applicationController } from '../controllers/application.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

// All application operations require authenticated session
router.use(requireAuth);

router.get('/:applicationId', (req, res, next) => applicationController.get(req, res, next));
router.patch('/:applicationId', (req, res, next) => applicationController.update(req, res, next));
router.delete('/:applicationId', (req, res, next) => applicationController.delete(req, res, next));

export { router as applicationRoutes };
