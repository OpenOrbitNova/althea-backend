import { Router } from 'express';
import { organizationController } from '../controllers/organization.controller';
import { memberController } from '../controllers/member.controller';
import { applicationController } from '../../applications/controllers/application.controller';
import { providerConfigController } from '../../providers/controllers/provider-config.controller';
import {
  requireAuth,
  requireOrganizationPermission,
  requireOrganizationRole,
} from '../../../middleware';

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

// Application management endpoints (ALE-BE-024, ALE-BE-025)
router.get(
  '/:organizationId/applications',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => applicationController.list(req, res, next),
);
router.post(
  '/:organizationId/applications',
  requireOrganizationPermission('application:create', 'organizationId'),
  (req, res, next) => applicationController.create(req, res, next),
);
router.get(
  '/:organizationId/applications/:applicationId',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => applicationController.get(req, res, next),
);
router.patch(
  '/:organizationId/applications/:applicationId',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.update(req, res, next),
);
router.delete(
  '/:organizationId/applications/:applicationId',
  requireOrganizationRole(['OWNER', 'ADMIN'], 'organizationId'),
  (req, res, next) => applicationController.delete(req, res, next),
);

// Redirect URI endpoints (ALE-BE-026)
router.get(
  '/:organizationId/applications/:applicationId/redirect-uris',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => applicationController.listRedirectUris(req, res, next),
);
router.post(
  '/:organizationId/applications/:applicationId/redirect-uris',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.addRedirectUri(req, res, next),
);
router.delete(
  '/:organizationId/applications/:applicationId/redirect-uris/:redirectUriId',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.deleteRedirectUri(req, res, next),
);

// Allowed Origin endpoints (ALE-BE-027)
router.get(
  '/:organizationId/applications/:applicationId/allowed-origins',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => applicationController.listAllowedOrigins(req, res, next),
);
router.post(
  '/:organizationId/applications/:applicationId/allowed-origins',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.addAllowedOrigin(req, res, next),
);
router.delete(
  '/:organizationId/applications/:applicationId/allowed-origins/:originId',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.deleteAllowedOrigin(req, res, next),
);

// Authentication Methods endpoints (ALE-BE-028)
router.get(
  '/:organizationId/applications/:applicationId/authentication',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => applicationController.getAuthentication(req, res, next),
);
router.patch(
  '/:organizationId/applications/:applicationId/authentication',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => applicationController.updateAuthentication(req, res, next),
);

// OAuth Provider Configuration endpoints (ALE-BE-031)
router.get(
  '/:organizationId/applications/:applicationId/providers',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => providerConfigController.list(req, res, next),
);
router.get(
  '/:organizationId/applications/:applicationId/providers/:provider',
  requireOrganizationPermission('application:view', 'organizationId'),
  (req, res, next) => providerConfigController.get(req, res, next),
);
router.put(
  '/:organizationId/applications/:applicationId/providers/:provider',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => providerConfigController.save(req, res, next),
);
router.delete(
  '/:organizationId/applications/:applicationId/providers/:provider',
  requireOrganizationPermission('application:manage', 'organizationId'),
  (req, res, next) => providerConfigController.delete(req, res, next),
);

export { router as organizationRoutes };

