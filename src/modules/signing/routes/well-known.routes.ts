import { Router } from 'express';
import { jwksController } from '../controllers/jwks.controller';
import { discoveryController } from '../controllers/discovery.controller';

const router = Router();

router.get('/jwks.json', (req, res) => jwksController.getJwks(req, res));
router.get('/openid-configuration', (req, res) => discoveryController.getOpenIdConfiguration(req, res));

export { router as wellKnownRoutes };

