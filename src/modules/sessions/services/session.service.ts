import crypto from 'crypto';
import { Types } from 'mongoose';
import { Session, SessionDocument } from '../models/session.model';
import { ApplicationSession } from '../models/application-session.model';
import { RefreshToken } from '../../tokens/models/refresh-token.model';
import { User, UserDocument } from '../../identity/models';
import { AuditLog } from '../../audit/models';
import { getConfig, getLogger } from '../../../config';
import { AuthorizationError, NotFoundError } from '../../../shared/errors';
import { RequestContext } from '../../providers/types';
import { parseUserAgent, ParsedDeviceInfo } from '../../../shared/utils/user-agent.util';

export interface CreateSessionParams {
  userId: string | Types.ObjectId;
  user?: UserDocument;
  applicationId?: string | Types.ObjectId;
  organizationId?: string | Types.ObjectId;
  ipAddress?: string;
  userAgent?: string;
  device?: string;
  ttlDays?: number;
  ctx?: RequestContext;
}

export interface SessionDto {
  sessionId: string;
  application?: {
    id: string;
    name: string;
    slug?: string;
  };
  device: ParsedDeviceInfo;
  ipAddress?: string;
  createdAt: Date;
  lastActiveAt: Date;
  expiresAt: Date;
  status: string;
  current: boolean;
}

export class SessionService {
  /**
   * ALE-BE-051: Centralized session creation after successful authentication.
   * Independent of authentication method (Password, Google, GitHub, SSO).
   */
  async createSession(params: CreateSessionParams): Promise<SessionDocument> {
    const logger = getLogger();

    // 1. Verify user existence and active status
    const user = params.user || (await User.findById(params.userId));
    if (!user) {
      throw new NotFoundError('User not found');
    }

    const userStatus = user.status || 'ACTIVE';
    if (userStatus !== 'ACTIVE') {
      logger.warn({ userId: user._id, status: user.status }, '[SessionService] Attempt to create session for inactive user');
      throw new AuthorizationError('Account is not active');
    }

    // 2. Generate unpredictable, cryptographically secure session ID (ALE-BE-051)
    const rawEntropy = crypto.randomBytes(24).toString('base64url');
    const sessionId = `ses_${rawEntropy}`;

    // 3. Device and metadata formatting
    const parsedUa = parseUserAgent(params.userAgent);
    const device = params.device || `${parsedUa.browser} on ${parsedUa.os}`;

    const config = getConfig();
    const ttlDays = params.ttlDays || config.SESSION_TTL_DAYS || 7;
    const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);

    // 4. Persist session
    const session = await Session.create({
      sessionId,
      userId: user._id,
      applicationId: params.applicationId ? new Types.ObjectId(params.applicationId) : undefined,
      organizationId: params.organizationId ? new Types.ObjectId(params.organizationId) : undefined,
      status: 'ACTIVE',
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      device,
      createdAt: new Date(),
      lastActiveAt: new Date(),
      expiresAt,
    });

    // 5. Emit security / audit event (ALE-BE-051 & Rule 6)
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'SESSION_CREATED',
      userId: user._id,
      applicationId: session.applicationId,
      organizationId: session.organizationId,
      urc: params.ctx?.urc,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      status: 'SUCCESS',
      metadata: {
        sessionId,
        device,
        expiresAt,
      },
    });

    logger.info(
      {
        sessionId: session.sessionId,
        userId: session.userId,
        applicationId: session.applicationId,
      },
      '[SessionService] Session created successfully',
    );

    return session;
  }

  /**
   * ALE-BE-055: Centralized session validation for browser authentication & SSO.
   * Validates that the session is active, not expired, and the user account is active.
   * Updates lastActiveAt timestamp to maintain idle activity tracking.
   */
  async validateSession(sessionId: string): Promise<{ session: SessionDocument; user: UserDocument } | null> {
    if (!sessionId || typeof sessionId !== 'string') {
      return null;
    }

    const session = await Session.findOne({
      sessionId: sessionId.trim(),
      status: 'ACTIVE',
      expiresAt: { $gt: new Date() },
    });

    if (!session) {
      return null;
    }

    const user = await User.findById(session.userId);
    if (!user || user.status !== 'ACTIVE') {
      return null;
    }

    // Touch lastActiveAt for session activity tracking
    session.lastActiveAt = new Date();
    if (typeof session.save === 'function') {
      await session.save();
    }

    return { session, user };
  }

  /**
   * ALE-BE-052: Retrieve safe active session metadata for the authenticated user.
   */
  async listUserSessions(
    userId: string | Types.ObjectId,
    currentSessionId?: string,
  ): Promise<SessionDto[]> {
    const sessions = await Session.find({
      userId: new Types.ObjectId(userId),
      status: 'ACTIVE',
      expiresAt: { $gt: new Date() },
    })
      .sort({ lastActiveAt: -1 })
      .populate('applicationId', 'name slug');

    return sessions.map((s) => {
      const parsedUa = parseUserAgent(s.userAgent);
      let appInfo: { id: string; name: string; slug?: string } | undefined;

      if (s.applicationId) {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const appObj = s.applicationId as any;
        appInfo = {
          id: appObj._id?.toString() || appObj.toString(),
          name: appObj.name || 'Application',
          slug: appObj.slug,
        };
      }

      return {
        sessionId: s.sessionId,
        application: appInfo,
        device: {
          type: parsedUa.type,
          browser: parsedUa.browser,
          os: parsedUa.os,
        },
        ipAddress: s.ipAddress,
        createdAt: s.createdAt,
        lastActiveAt: s.lastActiveAt,
        expiresAt: s.expiresAt,
        status: s.status,
        current: currentSessionId ? s.sessionId === currentSessionId : false,
      };
    });
  }

  /**
   * ALE-BE-053: Revoke an individual session belonging to the authenticated user.
   * Invalidates associated refresh-token families.
   */
  async revokeSession(
    userId: string | Types.ObjectId,
    sessionId: string,
    ctx: RequestContext = {},
  ): Promise<{ sessionId: string; revoked: boolean }> {
    const logger = getLogger();

    // Enforce ownership: query strictly by sessionId AND userId
    const session = await Session.findOne({
      sessionId,
      userId: new Types.ObjectId(userId),
    });

    if (!session) {
      throw new NotFoundError('Session not found');
    }

    if (session.status !== 'REVOKED') {
      session.status = 'REVOKED';
      session.revokedAt = new Date();
      session.revokedReason = 'USER_REQUEST';
      await session.save();
    }

    // Invalidate associated refresh token families (Rule 2)
    await RefreshToken.updateMany(
      { sessionId: session.sessionId },
      { status: 'REVOKED', revokedAt: new Date() },
    );

    // Invalidate application sessions if bound
    await ApplicationSession.updateMany(
      { sessionId: session.sessionId },
      { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'USER_REQUEST' },
    );

    // Emit audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'SESSION_REVOKED',
      userId: session.userId,
      applicationId: session.applicationId,
      organizationId: session.organizationId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        sessionId: session.sessionId,
        reason: 'USER_REQUEST',
      },
    });

    logger.info(
      { sessionId: session.sessionId, userId: session.userId },
      '[SessionService] Session revoked successfully',
    );

    return { sessionId: session.sessionId, revoked: true };
  }

  /**
   * ALE-BE-054: Revoke all active sessions belonging to the authenticated user.
   * Invalidate all associated refresh-token families.
   */
  async revokeAllSessions(
    userId: string | Types.ObjectId,
    options: { excludeSessionId?: string; ctx?: RequestContext } = {},
  ): Promise<{ revokedCount: number }> {
    const logger = getLogger();
    const userObjectId = new Types.ObjectId(userId);

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const filter: Record<string, any> = {
      userId: userObjectId,
      status: 'ACTIVE',
    };

    if (options.excludeSessionId) {
      filter.sessionId = { $ne: options.excludeSessionId };
    }

    const sessions = await Session.find(filter).select('sessionId');
    const sessionIds = sessions.map((s) => s.sessionId);

    if (sessionIds.length > 0) {
      // Batch revoke sessions
      await Session.updateMany(
        { sessionId: { $in: sessionIds } },
        { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'USER_REQUEST' },
      );

      // Invalidate all associated refresh token families
      await RefreshToken.updateMany(
        { sessionId: { $in: sessionIds } },
        { status: 'REVOKED', revokedAt: new Date() },
      );

      // Invalidate application sessions
      await ApplicationSession.updateMany(
        { sessionId: { $in: sessionIds } },
        { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'USER_REQUEST' },
      );
    }

    // Emit audit log
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'ALL_SESSIONS_REVOKED',
      userId: userObjectId,
      urc: options.ctx?.urc,
      ipAddress: options.ctx?.ipAddress,
      userAgent: options.ctx?.userAgent,
      status: 'SUCCESS',
      metadata: {
        revokedCount: sessionIds.length,
        excludedSessionId: options.excludeSessionId,
      },
    });

    logger.info(
      { userId: userObjectId, revokedCount: sessionIds.length },
      '[SessionService] All active sessions revoked successfully',
    );

    return { revokedCount: sessionIds.length };
  }
}

export const sessionService = new SessionService();
