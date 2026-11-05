import { v4 as uuidv4 } from 'uuid';
import mongoose, { Types } from 'mongoose';
import { AuditLog, AuditEventType, AuditEventStatus } from '../models';
import { getLogger } from '../../../config';

export interface CreateAuditLogParams {
  eventType: AuditEventType;
  userId?: Types.ObjectId | string;
  organizationId?: Types.ObjectId | string;
  applicationId?: Types.ObjectId | string;
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
  status?: AuditEventStatus;
}

export async function recordAuditEvent(params: CreateAuditLogParams): Promise<void> {
  const logger = getLogger();
  try {
    if (mongoose.connection.readyState !== 1) {
      logger.debug(
        { eventType: params.eventType },
        'Database connection offline, skipping audit log persistence',
      );
      return;
    }

    const eventId = `evt_${uuidv4().replace(/-/g, '')}`;
    await AuditLog.create({
      eventId,
      eventType: params.eventType,
      userId: params.userId,
      organizationId: params.organizationId,
      applicationId: params.applicationId,
      urc: params.urc,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: params.metadata,
      status: params.status ?? 'SUCCESS',
    });
  } catch (err) {
    logger.error({ err, eventType: params.eventType }, 'Failed to record audit log event');
  }
}
