import { Router } from 'express';
import { applicationController } from '../controllers/application.controller';
import { applicationUserController } from '../controllers/application-user.controller';
import { providerConfigRoutes } from '../../providers/routes';
import { requireAuth } from '../../../middleware';

const router = Router();

// All application operations require authenticated session
router.use(requireAuth);

router.get('/:applicationId', (req, res, next) => applicationController.get(req, res, next));
router.patch('/:applicationId', (req, res, next) => applicationController.update(req, res, next));
router.delete('/:applicationId', (req, res, next) => applicationController.delete(req, res, next));

// Application Credentials Rotation (ALE-BE-070)
router.post('/:applicationId/credentials/rotate', (req, res, next) =>
  applicationController.rotateSecret(req, res, next),
);

// Application Integration Metadata (ALE-BE-071)
router.get('/:applicationId/integration', (req, res, next) =>
  applicationController.getIntegration(req, res, next),
);

// Application Users & Access routes (WILD-008 & WILD-009)
router.get('/:applicationId/users', (req, res, next) => applicationUserController.list(req, res, next));
router.post('/:applicationId/users', (req, res, next) => applicationUserController.grant(req, res, next));
router.get('/:applicationId/users/:userId', (req, res, next) => applicationUserController.get(req, res, next));
router.patch('/:applicationId/users/:userId', (req, res, next) => applicationUserController.update(req, res, next));
router.delete('/:applicationId/users/:userId', (req, res, next) => applicationUserController.revoke(req, res, next));

// Application Access Policy routes (ALE-BE-098)
router.get('/:applicationId/access-policy', (req, res, next) =>
  applicationController.getAccessPolicy(req, res, next),
);
router.put('/:applicationId/access-policy', (req, res, next) =>
  applicationController.updateAccessPolicy(req, res, next),
);

// Application Invitations routes (ALE-BE-099)
router.post('/:applicationId/invitations', (req, res, next) =>
  applicationController.createInvitation(req, res, next),
);
router.get('/:applicationId/invitations', (req, res, next) =>
  applicationController.listInvitations(req, res, next),
);
router.delete('/:applicationId/invitations/:invitationId', (req, res, next) =>
  applicationController.revokeInvitation(req, res, next),
);

// Redirect URI routes (ALE-BE-026)
router.get('/:applicationId/redirect-uris', (req, res, next) =>
  applicationController.listRedirectUris(req, res, next),
);
router.post('/:applicationId/redirect-uris', (req, res, next) =>
  applicationController.addRedirectUri(req, res, next),
);
router.delete('/:applicationId/redirect-uris/:redirectUriId', (req, res, next) =>
  applicationController.deleteRedirectUri(req, res, next),
);

// Allowed Origin routes (ALE-BE-027)
router.get('/:applicationId/allowed-origins', (req, res, next) =>
  applicationController.listAllowedOrigins(req, res, next),
);
router.post('/:applicationId/allowed-origins', (req, res, next) =>
  applicationController.addAllowedOrigin(req, res, next),
);
router.delete('/:applicationId/allowed-origins/:originId', (req, res, next) =>
  applicationController.deleteAllowedOrigin(req, res, next),
);

// Authentication Methods routes (ALE-BE-028)
router.get('/:applicationId/authentication', (req, res, next) =>
  applicationController.getAuthentication(req, res, next),
);
router.patch('/:applicationId/authentication', (req, res, next) =>
  applicationController.updateAuthentication(req, res, next),
);

// OAuth Provider Configuration routes (ALE-BE-031)
router.use('/:applicationId/providers', providerConfigRoutes);

export { router as applicationRoutes };

