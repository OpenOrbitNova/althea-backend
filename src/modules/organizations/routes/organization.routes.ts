import { Router } from 'express';
import { organizationController } from '../controllers/organization.controller';
import { memberController } from '../controllers/member.controller';
import { requireAuth, requireOrganizationPermission } from '../../../middleware';

const router = Router();

// All organization operations require authenticated session
router.use(requireAuth);

// Base organization endpoints
router.post('/', (req, res, next) => organizationController.create(req, res, next));
router.get('/', (req, res, next) => organizationController.list(req, res, next));
router.get(
  '/:idOrSlug',
  requireOrganizationPermission('org:view', 'idOrSlug'),
  (req, res, next) => organizationController.get(req, res, next),
);
router.patch(
  '/:idOrSlug',
  requireOrganizationPermission('org:update', 'idOrSlug'),
  (req, res, next) => organizationController.update(req, res, next),
);
router.delete(
  '/:idOrSlug',
  requireOrganizationPermission('org:delete', 'idOrSlug'),
  (req, res, next) => organizationController.delete(req, res, next),
);

// Member management endpoints (ALE-BE-023)
router.get(
  '/:organizationId/members',
  requireOrganizationPermission('member:view', 'organizationId'),
  (req, res, next) => memberController.list(req, res, next),
);
router.post(
  '/:organizationId/members',
  requireOrganizationPermission('member:add', 'organizationId'),
  (req, res, next) => memberController.add(req, res, next),
);
router.patch(
  '/:organizationId/members/:memberId',
  requireOrganizationPermission('member:update_role', 'organizationId'),
  (req, res, next) => memberController.updateRole(req, res, next),
);
router.delete(
  '/:organizationId/members/:memberId',
  requireOrganizationPermission('member:remove', 'organizationId'),
  (req, res, next) => memberController.remove(req, res, next),
);

export { router as organizationRoutes };

