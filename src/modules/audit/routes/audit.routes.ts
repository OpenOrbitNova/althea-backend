import { Router } from 'express';
import { requireAuth } from '../../../middleware';
import { auditController } from '../controllers/audit.controller';

const router = Router({ mergeParams: true });

// ALE-BE-064: GET /api/v1/organizations/:organizationId/audit-logs
router.get('/', requireAuth, (req, res, next) => {
  auditController.getOrganizationAuditLogs(req, res, next);
});

export const auditRoutes = router;

