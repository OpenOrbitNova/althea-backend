import { Router } from 'express';
import { accountLinkingController } from '../controllers/account-linking.controller';
import { requireAuth } from '../../../middleware';

const router = Router();

router.use(requireAuth);

router.get('/', (req, res, next) => accountLinkingController.getIdentities(req, res, next));
router.post('/:provider/link', (req, res, next) => accountLinkingController.linkProvider(req, res, next));
router.delete('/:identityId', (req, res, next) => accountLinkingController.unlinkProvider(req, res, next));
router.get('/duplicates', (req, res, next) => accountLinkingController.getDuplicates(req, res, next));

export { router as accountLinkingRoutes };

