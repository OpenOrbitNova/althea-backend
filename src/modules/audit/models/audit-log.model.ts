import { Schema, model, Document, Types } from 'mongoose';
import { sanitizeLogData } from '../../../config/logger';

export const AUDIT_EVENT_TYPES = [
  // Authentication
  'USER_REGISTERED',
  'LOGIN_SUCCESS',
  'LOGIN_FAILED',
  'ACCOUNT_LOCKED',
  'LOGOUT',
  'PASSWORD_CHANGED',
  'PASSWORD_RESET_REQUESTED',
  'PASSWORD_RESET_COMPLETED',
  'AUTHENTICATION_FAILED',

  // Sessions
  'SESSION_CREATED',
  'SESSION_REVOKED',
  'ALL_SESSIONS_REVOKED',
  'SESSION_REVOKED_ALL',

  // Tokens & OAuth
  'TOKEN_ISSUED',
  'TOKEN_REFRESHED',
  'TOKEN_REVOKED',
  'REFRESH_TOKEN_REUSE_DETECTED',
  'OAUTH_LOGIN',
  'OAUTH_AUTHORIZE_REQUESTED',
  'OAUTH_AUTHORIZATION_STARTED',
  'OAUTH_AUTHORIZATION_SUCCESS',
  'OAUTH_AUTHORIZATION_FAILED',
  'OAUTH_TOKEN_ISSUED',
  'OAUTH_TOKEN_REFRESHED',
  'OAUTH_TOKEN_REVOKED',
  'OAUTH_TRANSACTION_CREATED',
  'OAUTH_TRANSACTION_AUTHENTICATED',
  'OAUTH_TRANSACTION_COMPLETED',
  'OAUTH_TRANSACTION_CANCELLED',
  'SSO_SESSION_DETECTED',
  'SSO_SESSION_AUTHORIZED',
  'AUTHORIZATION_CODE_GENERATED',
  'AUTHORIZATION_CODE_CONSUMED',
  'AUTHORIZATION_CODE_EXPIRED',
  'AUTHORIZATION_CODE_REUSED',

  // Organizations
  'ORGANIZATION_CREATED',
  'ORGANIZATION_UPDATED',
  'ORGANIZATION_DELETED',
  'ORGANIZATION_MEMBER_ADDED',
  'ORGANIZATION_MEMBER_ROLE_CHANGED',
  'ORGANIZATION_MEMBER_REMOVED',
  'MEMBER_ADDED',
  'MEMBER_REMOVED',
  'MEMBER_ROLE_CHANGED',

  // Applications
  'APPLICATION_CREATED',
  'APPLICATION_UPDATED',
  'APPLICATION_DELETED',
  'APPLICATION_AUTH_CONFIG_UPDATED',
  'CLIENT_SECRET_CREATED',
  'CLIENT_SECRET_ROTATED',
  'REDIRECT_URI_ADDED',
  'REDIRECT_URI_REMOVED',
  'ALLOWED_ORIGIN_ADDED',
  'ALLOWED_ORIGIN_REMOVED',
  'ORIGIN_ADDED',
  'ORIGIN_REMOVED',
  'APPLICATION_ACCESS_GRANTED',
  'APPLICATION_ACCESS_REVOKED',
  'APPLICATION_ACCESS_UPDATED',
  'APPLICATION_USER_ROLE_ASSIGNED',

  // External Identities
  'GITHUB_AUTHORIZATION_STARTED',
  'GITHUB_AUTHORIZATION_FAILED',
  'GITHUB_AUTHENTICATION_SUCCESS',
  'GITHUB_AUTHENTICATION_FAILED',
  'GOOGLE_AUTHORIZATION_STARTED',
  'GOOGLE_AUTHORIZATION_FAILED',
  'GOOGLE_AUTHENTICATION_SUCCESS',
  'GOOGLE_AUTHENTICATION_FAILED',
  'EXTERNAL_IDENTITY_CREATED',
  'EXTERNAL_IDENTITY_LINKED',
  'EXTERNAL_IDENTITY_UNLINKED',
  'PROVIDER_CONFIG_CREATED',
  'PROVIDER_CONFIG_UPDATED',
  'PROVIDER_CONFIG_DELETED',

  // Security & Violations
  'IDENTITY_CONFLICT_DETECTED',
  'TENANT_ACCESS_DENIED',
  'APPLICATION_ACCESS_DENIED',
  'RATE_LIMIT_EXCEEDED',

  // Epic 28: Application Authentication, Hosted Login & SSO
  'APPLICATION_TOKEN_ISSUED',
  'APPLICATION_TOKEN_REJECTED',
  'HOSTED_LOGIN_STARTED',
  'HOSTED_LOGIN_EXPIRED',
  'HOSTED_LOGIN_FAILED',
  'SSO_SESSION_REUSED',
  'APPLICATION_USER_PROVISIONED',
  'APPLICATION_USER_LOGIN',
  'APPLICATION_USER_ACCESS_DENIED',
  'APPLICATION_INVITATION_CREATED',
  'APPLICATION_INVITATION_ACCEPTED',
  'APPLICATION_INVITATION_REJECTED',
  'APPLICATION_DOMAIN_ALLOWED',
  'APPLICATION_DOMAIN_REJECTED',
  'APPLICATION_ACCESS_POLICY_CHANGED',
] as const;

export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

export const AUDIT_CATEGORIES = [
  'AUTHENTICATION',
  'OAUTH',
  'SESSIONS',
  'ORGANIZATIONS',
  'APPLICATIONS',
  'SECURITY',
  'SYSTEM',
] as const;

export type AuditCategory = (typeof AUDIT_CATEGORIES)[number];

export const AUDIT_SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type AuditSeverity = (typeof AUDIT_SEVERITIES)[number];

export type AuditEventStatus = 'SUCCESS' | 'FAILURE';

export interface IAuditLog {
  _id: Types.ObjectId;
  eventId: string;
  eventType: AuditEventType;
  category: AuditCategory;
  severity: AuditSeverity;
  status: AuditEventStatus;
  userId?: Types.ObjectId;
  organizationId?: Types.ObjectId;
  applicationId?: Types.ObjectId;
  sessionId?: string;
  requestId?: string;
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
  createdAt: Date;
}

export type AuditLogDocument = IAuditLog & Document<Types.ObjectId>;

const auditLogSchema = new Schema<AuditLogDocument>(
  {
    eventId: {
      type: String,
      required: [true, 'Event ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    eventType: {
      type: String,
      enum: AUDIT_EVENT_TYPES,
      required: true,
      index: true,
    },
    category: {
      type: String,
      enum: AUDIT_CATEGORIES,
      default: 'SYSTEM',
      required: true,
      index: true,
    },
    severity: {
      type: String,
      enum: AUDIT_SEVERITIES,
      default: 'LOW',
      required: true,
      index: true,
    },
    status: {
      type: String,
      enum: ['SUCCESS', 'FAILURE'],
      default: 'SUCCESS',
      required: true,
      index: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      index: true,
    },
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      index: true,
    },
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      index: true,
    },
    sessionId: {
      type: String,
      trim: true,
      index: true,
    },
    requestId: {
      type: String,
      trim: true,
      index: true,
    },
    urc: {
      type: String,
      trim: true,
      index: true,
    },
    ipAddress: {
      type: String,
      trim: true,
    },
    userAgent: {
      type: String,
      trim: true,
    },
    metadata: {
      type: Schema.Types.Mixed,
      default: {},
    },
    createdAt: {
      type: Date,
      default: Date.now,
      required: true,
      index: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'audit_logs',
  },
);

// Pre-save hook to ensure sensitive data is never persisted in audit log metadata
auditLogSchema.pre('save', function (next) {
  if (this.metadata) {
    this.metadata = sanitizeLogData(this.metadata);
  }
  // Sync urc and requestId
  if (this.urc && !this.requestId) {
    this.requestId = this.urc;
  } else if (this.requestId && !this.urc) {
    this.urc = this.requestId;
  }
  next();
});

// Compound indexes for time-series and filtered audit queries
auditLogSchema.index({ eventType: 1, createdAt: -1 });
auditLogSchema.index({ userId: 1, createdAt: -1 });
auditLogSchema.index({ organizationId: 1, createdAt: -1 });
auditLogSchema.index({ organizationId: 1, category: 1, createdAt: -1 });
auditLogSchema.index({ organizationId: 1, severity: 1, createdAt: -1 });
auditLogSchema.index({ organizationId: 1, status: 1, createdAt: -1 });
auditLogSchema.index({ applicationId: 1, createdAt: -1 });

export const AuditLog = model<AuditLogDocument>('AuditLog', auditLogSchema);
