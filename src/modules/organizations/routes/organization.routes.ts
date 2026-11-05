import { Router } from 'express';
import { organizationController } from '../controllers/organization.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

// All organization operations require authenticated session
router.use(requireAuth);

router.post('/', (req, res, next) => organizationController.create(req, res, next));
router.get('/', (req, res, next) => organizationController.list(req, res, next));
router.get('/:idOrSlug', (req, res, next) => organizationController.get(req, res, next));
router.patch('/:idOrSlug', (req, res, next) => organizationController.update(req, res, next));
router.delete('/:idOrSlug', (req, res, next) => organizationController.delete(req, res, next));

export { router as organizationRoutes };
