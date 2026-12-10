import { Types } from 'mongoose';
import { AuditLog, IAuditLog } from '../models/audit-log.model';
import { Application } from '../../applications/models/application.model';
import { parseUserAgent } from '../../../shared/utils/user-agent.util';

export interface LoginHistoryEntry {
  id: string;
  timestamp: Date;
  status: 'SUCCESS' | 'FAILURE';
  authenticationMethod: string;
  ipAddress?: string;
  userAgent: string;
  device?: string;
  application?: {
    id: string;
    name: string;
  };
}

export interface PaginationOptions {
  page?: number | string;
  limit?: number | string;
}

export interface PaginatedLoginHistory {
  data: LoginHistoryEntry[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export class LoginHistoryService {
  /**
   * ALE-BE-060: Retrieve paginated login history for an authenticated user.
   * Only returns events belonging to the user. Sensitive information is never exposed.
   */
  async getLoginHistory(
    userId: string | Types.ObjectId,
    options: PaginationOptions = {},
  ): Promise<PaginatedLoginHistory> {
    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;

    let page = typeof options.page === 'string' ? parseInt(options.page, 10) : (options.page ?? 1);
    let limit = typeof options.limit === 'string' ? parseInt(options.limit, 10) : (options.limit ?? 25);

    if (isNaN(page) || page < 1) page = 1;
    if (isNaN(limit) || limit < 1) limit = 25;
    if (limit > 100) limit = 100;

    const skip = (page - 1) * limit;

    const filter = {
      userId: userObjectId,
      eventType: {
        $in: [
          'LOGIN_SUCCESS',
          'LOGIN_FAILED',
          'OAUTH_LOGIN',
          'GITHUB_AUTHENTICATION_SUCCESS',
          'GITHUB_AUTHENTICATION_FAILED',
          'GOOGLE_AUTHENTICATION_SUCCESS',
          'GOOGLE_AUTHENTICATION_FAILED',
          'SSO_SESSION_AUTHORIZED',
        ],
      },
    };

    const [events, total] = await Promise.all([
      AuditLog.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      AuditLog.countDocuments(filter),
    ]);

    // Batch resolve application names for events with applicationId
    const appIds = [
      ...new Set(
        events
          .map((e) => e.applicationId?.toString())
          .filter((id): id is string => Boolean(id)),
      ),
    ];

    const appMap = new Map<string, { id: string; name: string }>();
    if (appIds.length > 0) {
      const apps = await Application.find({ _id: { $in: appIds } }).select('_id name');
      for (const app of apps) {
        appMap.set(app._id.toString(), {
          id: app._id.toString(),
          name: app.name,
        });
      }
    }

    const data: LoginHistoryEntry[] = events.map((event) => {
      const parsedUa = parseUserAgent(event.userAgent);
      const deviceStr = `${parsedUa.browser} on ${parsedUa.os}`;

      return {
        id: event.eventId || (event as IAuditLog)._id.toString(),
        timestamp: event.createdAt,
        status: event.status === 'SUCCESS' ? 'SUCCESS' : 'FAILURE',
        authenticationMethod: this.resolveAuthMethod(event),
        ipAddress: event.ipAddress || 'Unknown',
        userAgent: parsedUa.browser,
        device: deviceStr,
        application: event.applicationId
          ? appMap.get(event.applicationId.toString())
          : undefined,
      };
    });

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

  private resolveAuthMethod(event: Partial<IAuditLog>): string {
    const metadata = event.metadata || {};
    if (metadata.provider && typeof metadata.provider === 'string') {
      return metadata.provider.toUpperCase();
    }
    if (metadata.authenticationMethod && typeof metadata.authenticationMethod === 'string') {
      return metadata.authenticationMethod.toUpperCase();
    }
    if (event.eventType?.includes('GOOGLE')) {
      return 'GOOGLE';
    }
    if (event.eventType?.includes('GITHUB')) {
      return 'GITHUB';
    }
    if (event.eventType === 'SSO_SESSION_AUTHORIZED') {
      return 'SSO';
    }
    return 'PASSWORD';
  }
}

export const loginHistoryService = new LoginHistoryService();

