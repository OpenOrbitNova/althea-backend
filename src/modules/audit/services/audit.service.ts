import { v4 as uuidv4 } from 'uuid';
import mongoose, { Types } from 'mongoose';
import {
  AuditLog,
  AuditEventType,
  AuditCategory,
  AuditSeverity,
  AuditEventStatus,
} from '../models';
import { getLogger, sanitizeLogData } from '../../../config';

export interface RecordAuditParams {
  event?: AuditEventType;
  eventType?: AuditEventType;
  category?: AuditCategory;
  severity?: AuditSeverity;
  status?: AuditEventStatus;
  userId?: Types.ObjectId | string;
  organizationId?: Types.ObjectId | string;
  applicationId?: Types.ObjectId | string;
  sessionId?: Types.ObjectId | string;
  requestId?: string;
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
}

export interface QueryAuditLogsOptions {
  applicationId?: string;
  userId?: string;
  event?: string;
  category?: string;
  severity?: string;
  status?: string;
  startDate?: string;
  endDate?: string;
  page?: number | string;
  limit?: number | string;
}

export interface AuditLogDto {
  id: string;
  eventId: string;
  event: AuditEventType;
  category: AuditCategory;
  severity: AuditSeverity;
  status: AuditEventStatus;
  userId?: string;
  organizationId?: string;
  applicationId?: string;
  sessionId?: string;
  requestId?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
  createdAt: Date;
}

export interface PaginatedAuditLogs {
  data: AuditLogDto[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export class AuditService {
  /**
   * ALE-BE-063: Centralized audit recording capability.
   * Standardizes events, enforces tenant & context relationships,
   * automatically sanitizes sensitive keys, and prevents unhandled crashes.
   */
  async record(params: RecordAuditParams): Promise<void> {
    const logger = getLogger();
    const eventType = params.event || params.eventType;

    if (!eventType) {
      logger.warn('Audit record skipped: event type is required');
      return;
    }

    try {
      if (mongoose.connection.readyState !== 1) {
        logger.debug(
          { eventType },
          'Database connection offline, skipping audit log persistence',
        );
        return;
      }

      const category = params.category || this.inferCategory(eventType);
      const severity = params.severity || this.inferSeverity(eventType, params.status);
      const status: AuditEventStatus = params.status ?? (eventType.includes('FAIL') || eventType.includes('DENIED') ? 'FAILURE' : 'SUCCESS');

      const eventId = `evt_${uuidv4().replace(/-/g, '')}`;
      const requestId = params.requestId || params.urc;
      const sessionIdStr = params.sessionId ? params.sessionId.toString() : undefined;

      // Clean metadata and strip any credentials/tokens/secrets
      const cleanMetadata = params.metadata ? sanitizeLogData(params.metadata) : {};

      await AuditLog.create({
        eventId,
        eventType,
        category,
        severity,
        status,
        userId: params.userId ? new Types.ObjectId(params.userId.toString()) : undefined,
        organizationId: params.organizationId ? new Types.ObjectId(params.organizationId.toString()) : undefined,
        applicationId: params.applicationId ? new Types.ObjectId(params.applicationId.toString()) : undefined,
        sessionId: sessionIdStr,
        requestId,
        urc: requestId,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        metadata: cleanMetadata,
      });
    } catch (err) {
      logger.error({ err, eventType }, 'Failed to record centralized audit event');
    }
  }

  /**
   * Infers event category if not explicitly supplied.
   */
  public inferCategory(event: AuditEventType): AuditCategory {
    if (
      event.startsWith('LOGIN') ||
      event.startsWith('LOGOUT') ||
      event.startsWith('PASSWORD') ||
      event.startsWith('USER_') ||
      event.startsWith('AUTHENTICATION') ||
      event.startsWith('ACCOUNT_')
    ) {
      return 'AUTHENTICATION';
    }

    if (
      event.startsWith('OAUTH') ||
      event.startsWith('TOKEN') ||
      event.startsWith('AUTHORIZATION_CODE') ||
      event.startsWith('REFRESH_TOKEN') ||
      event.startsWith('SSO') ||
      event.startsWith('HOSTED_LOGIN')
    ) {
      return 'OAUTH';
    }

    if (event.startsWith('SESSION') || event === 'ALL_SESSIONS_REVOKED') {
      return 'SESSIONS';
    }

    if (event.startsWith('ORGANIZATION') || event.startsWith('MEMBER_')) {
      return 'ORGANIZATIONS';
    }

    if (
      event.startsWith('APPLICATION') ||
      event.startsWith('REDIRECT_URI') ||
      event.startsWith('ALLOWED_ORIGIN') ||
      event.startsWith('ORIGIN_') ||
      event.startsWith('CLIENT_SECRET')
    ) {
      return 'APPLICATIONS';
    }

    if (
      event.includes('DENIED') ||
      event.includes('CONFLICT') ||
      event.includes('LOCKED') ||
      event === 'RATE_LIMIT_EXCEEDED'
    ) {
      return 'SECURITY';
    }

    return 'SYSTEM';
  }

  /**
   * Infers default severity based on event nature and status.
   */
  public inferSeverity(event: AuditEventType, status?: AuditEventStatus): AuditSeverity {
    if (
      event === 'REFRESH_TOKEN_REUSE_DETECTED' ||
      event === 'AUTHORIZATION_CODE_REUSED' ||
      event === 'ACCOUNT_LOCKED' ||
      event === 'TENANT_ACCESS_DENIED'
    ) {
      return 'CRITICAL';
    }

    if (
      event === 'CLIENT_SECRET_ROTATED' ||
      event === 'IDENTITY_CONFLICT_DETECTED' ||
      event === 'RATE_LIMIT_EXCEEDED' ||
      event === 'APPLICATION_DELETED' ||
      event === 'ORGANIZATION_DELETED' ||
      event === 'MEMBER_REMOVED' ||
      event.includes('FAILED') ||
      event.includes('REJECTED') ||
      event.includes('DENIED') ||
      status === 'FAILURE'
    ) {
      return 'MEDIUM';
    }

    if (event === 'PASSWORD_CHANGED' || event === 'ALL_SESSIONS_REVOKED') {
      return 'MEDIUM';
    }

    return 'LOW';
  }

  /**
   * ALE-BE-064: Retrieve paginated and filtered audit events for an organization.
   * Strict tenant isolation: strictly scoped by organizationId.
   */
  async getOrganizationAuditLogs(
    organizationId: string | Types.ObjectId,
    options: QueryAuditLogsOptions = {},
  ): Promise<PaginatedAuditLogs> {
    const orgObjectId =
      typeof organizationId === 'string' ? new Types.ObjectId(organizationId) : organizationId;

    let page =
      typeof options.page === 'string' ? parseInt(options.page, 10) : (options.page ?? 1);
    let limit =
      typeof options.limit === 'string' ? parseInt(options.limit, 10) : (options.limit ?? 25);

    if (isNaN(page) || page < 1) page = 1;
    if (isNaN(limit) || limit < 1) limit = 25;
    if (limit > 100) limit = 100;

    const skip = (page - 1) * limit;

    const filter: Record<string, unknown> = {
      organizationId: orgObjectId,
    };

    if (options.applicationId && Types.ObjectId.isValid(options.applicationId)) {
      filter.applicationId = new Types.ObjectId(options.applicationId);
    }

    if (options.userId && Types.ObjectId.isValid(options.userId)) {
      filter.userId = new Types.ObjectId(options.userId);
    }

    if (options.event) {
      filter.eventType = options.event;
    }

    if (options.category) {
      filter.category = options.category.toUpperCase();
    }

    if (options.severity) {
      filter.severity = options.severity.toUpperCase();
    }

    if (options.status) {
      filter.status = options.status.toUpperCase();
    }

    if (options.startDate || options.endDate) {
      const dateFilter: Record<string, Date> = {};
      if (options.startDate) {
        const d = new Date(options.startDate);
        if (!isNaN(d.getTime())) dateFilter.$gte = d;
      }
      if (options.endDate) {
        const d = new Date(options.endDate);
        if (!isNaN(d.getTime())) dateFilter.$lte = d;
      }
      if (Object.keys(dateFilter).length > 0) {
        filter.createdAt = dateFilter;
      }
    }

    const [logs, total] = await Promise.all([
      AuditLog.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
      AuditLog.countDocuments(filter),
    ]);

    const data: AuditLogDto[] = logs.map((log) => ({
      id: log.eventId || (log as any)._id.toString(),
      eventId: log.eventId || (log as any)._id.toString(),
      event: log.eventType,
      category: log.category,
      severity: log.severity,
      status: log.status,
      userId: log.userId?.toString(),
      organizationId: log.organizationId?.toString(),
      applicationId: log.applicationId?.toString(),
      sessionId: log.sessionId,
      requestId: log.requestId || log.urc,
      ipAddress: log.ipAddress,
      userAgent: log.userAgent,
      metadata: log.metadata,
      createdAt: log.createdAt,
    }));

    return {
      data,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit) || 1,
      },
    };
  }
}

export const auditService = new AuditService();

/**
 * Backward-compatibility wrapper for existing modules.
 */
export async function recordAuditEvent(params: RecordAuditParams): Promise<void> {
  await auditService.record(params);
}
