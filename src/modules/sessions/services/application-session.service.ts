import crypto from 'crypto';
import { Types } from 'mongoose';
import { ApplicationSession, ApplicationSessionDocument } from '../models/application-session.model';
import { AuthenticationError, ForbiddenError, NotFoundError } from '../../../shared/errors';
import { getLogger } from '../../../config';

export interface CreateAppSessionParams {
  userId: string | Types.ObjectId;
  organizationId: string | Types.ObjectId;
  applicationId: string | Types.ObjectId;
  ipAddress?: string;
  userAgent?: string;
  device?: string;
  ttlDays?: number;
}

export class ApplicationSessionService {
  /**
   * WILD-015: Creates an application-specific session.
   */
  async createSession(params: CreateAppSessionParams): Promise<ApplicationSessionDocument> {
    const sessionId = `app_ses_${crypto.randomBytes(24).toString('base64url')}`;
    const ttlDays = params.ttlDays || 7;
    const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);

    const session = await ApplicationSession.create({
      sessionId,
      userId: new Types.ObjectId(params.userId),
      organizationId: new Types.ObjectId(params.organizationId),
      applicationId: new Types.ObjectId(params.applicationId),
      status: 'ACTIVE',
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      device: params.device,
      lastActiveAt: new Date(),
      expiresAt,
    });

    getLogger().info(
      {
        sessionId: session.sessionId,
        userId: session.userId,
        applicationId: session.applicationId,
        organizationId: session.organizationId,
      },
      '[ApplicationSessionService] Application session created',
    );

    return session;
  }

  /**
   * WILD-015: Validates an application session and enforces application & tenant isolation.
   */
  async validateSession(
    sessionId: string,
    expectedContext: { applicationId: string | Types.ObjectId; organizationId?: string | Types.ObjectId },
  ): Promise<ApplicationSessionDocument> {
    const session = await ApplicationSession.findOne({ sessionId });
    if (!session) {
      throw new AuthenticationError('Invalid or expired application session');
    }

    if (session.status !== 'ACTIVE') {
      throw new AuthenticationError(`Application session has been ${session.status.toLowerCase()}`);
    }

    if (session.expiresAt.getTime() < Date.now()) {
      session.status = 'EXPIRED';
      await session.save();
      throw new AuthenticationError('Application session has expired');
    }

    // Application boundary check (WILD-015)
    const expectedAppId = expectedContext.applicationId.toString();
    if (session.applicationId.toString() !== expectedAppId) {
      throw new ForbiddenError('Application session cannot be used for this application');
    }

    // Tenant boundary check (WILD-015)
    if (expectedContext.organizationId) {
      const expectedOrgId = expectedContext.organizationId.toString();
      if (session.organizationId.toString() !== expectedOrgId) {
        throw new ForbiddenError('Application session cannot cross tenant boundaries');
      }
    }

    // Slide lastActiveAt
    session.lastActiveAt = new Date();
    await session.save();

    return session;
  }

  /**
   * WILD-015: Revokes an application session.
   */
  async revokeSession(sessionId: string, reason?: string): Promise<ApplicationSessionDocument> {
    const session = await ApplicationSession.findOne({ sessionId });
    if (!session) {
      throw new NotFoundError('Application session not found');
    }

    session.status = 'REVOKED';
    session.revokedAt = new Date();
    session.revokedReason = reason;
    await session.save();

    return session;
  }
}

export const applicationSessionService = new ApplicationSessionService();

