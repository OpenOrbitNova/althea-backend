import { Router } from 'express';
import { providerConfigController } from '../controllers/provider-config.controller';
import { requireAuth } from '../../../middleware';

const router = Router({ mergeParams: true });

// All provider configuration endpoints require authenticated session
router.use(requireAuth);

router.get('/', (req, res, next) => providerConfigController.list(req, res, next));
router.get('/:provider', (req, res, next) => providerConfigController.get(req, res, next));
router.put('/:provider', (req, res, next) => providerConfigController.save(req, res, next));
router.delete('/:provider', (req, res, next) => providerConfigController.delete(req, res, next));

export { router as providerConfigRoutes };

