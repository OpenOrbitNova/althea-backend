import { Schema, model, Document, Types } from 'mongoose';
import { sanitizeLogData } from '../../../config/logger';

export type AuditEventType =
  | 'USER_REGISTERED'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'ACCOUNT_LOCKED'
  | 'LOGOUT'
  | 'SESSION_CREATED'
  | 'SESSION_REVOKED'
  | 'TOKEN_ISSUED'
  | 'TOKEN_REFRESHED'
  | 'TOKEN_REVOKED'
  | 'ORGANIZATION_CREATED'
  | 'ORGANIZATION_UPDATED'
  | 'ORGANIZATION_DELETED'
  | 'ORGANIZATION_MEMBER_ADDED'
  | 'ORGANIZATION_MEMBER_ROLE_CHANGED'
  | 'ORGANIZATION_MEMBER_REMOVED'
  | 'APPLICATION_CREATED'
  | 'APPLICATION_UPDATED'
  | 'APPLICATION_DELETED'
  | 'APPLICATION_AUTH_CONFIG_UPDATED'
  | 'REDIRECT_URI_ADDED'
  | 'REDIRECT_URI_REMOVED'
  | 'ALLOWED_ORIGIN_ADDED'
  | 'ALLOWED_ORIGIN_REMOVED'
  | 'PROVIDER_CONFIG_CREATED'
  | 'PROVIDER_CONFIG_UPDATED'
  | 'PROVIDER_CONFIG_DELETED'
  | 'PASSWORD_CHANGED'
  | 'OAUTH_LOGIN'
  | 'OAUTH_AUTHORIZE_REQUESTED'
  | 'OAUTH_TRANSACTION_CREATED'
  | 'OAUTH_TRANSACTION_AUTHENTICATED'
  | 'OAUTH_TRANSACTION_COMPLETED'
  | 'OAUTH_TRANSACTION_CANCELLED'
  | 'GITHUB_AUTHORIZATION_STARTED'
  | 'GITHUB_AUTHORIZATION_FAILED'
  | 'GITHUB_AUTHENTICATION_SUCCESS'
  | 'GITHUB_AUTHENTICATION_FAILED'
  | 'EXTERNAL_IDENTITY_CREATED'
  | 'EXTERNAL_IDENTITY_LINKED'
  | 'EXTERNAL_IDENTITY_UNLINKED';

export type AuditEventStatus = 'SUCCESS' | 'FAILURE';

export interface IAuditLog {
  _id: Types.ObjectId;
  eventId: string;
  eventType: AuditEventType;
  userId?: Types.ObjectId;
  organizationId?: Types.ObjectId;
  applicationId?: Types.ObjectId;
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
  status: AuditEventStatus;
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
      enum: [
        'USER_REGISTERED',
        'LOGIN_SUCCESS',
        'LOGIN_FAILED',
        'ACCOUNT_LOCKED',
        'LOGOUT',
        'SESSION_CREATED',
        'SESSION_REVOKED',
        'TOKEN_ISSUED',
        'TOKEN_REFRESHED',
        'TOKEN_REVOKED',
        'ORGANIZATION_CREATED',
        'ORGANIZATION_UPDATED',
        'ORGANIZATION_DELETED',
        'ORGANIZATION_MEMBER_ADDED',
        'ORGANIZATION_MEMBER_ROLE_CHANGED',
        'ORGANIZATION_MEMBER_REMOVED',
        'APPLICATION_CREATED',
        'APPLICATION_UPDATED',
        'APPLICATION_DELETED',
        'APPLICATION_AUTH_CONFIG_UPDATED',
        'REDIRECT_URI_ADDED',
        'REDIRECT_URI_REMOVED',
        'ALLOWED_ORIGIN_ADDED',
        'ALLOWED_ORIGIN_REMOVED',
        'PASSWORD_CHANGED',
        'OAUTH_LOGIN',
      ],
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
    status: {
      type: String,
      enum: ['SUCCESS', 'FAILURE'],
      default: 'SUCCESS',
      required: true,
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
  next();
});

// Compound indexes for time-series and filtered audit queries
auditLogSchema.index({ eventType: 1, createdAt: -1 });
auditLogSchema.index({ userId: 1, createdAt: -1 });
auditLogSchema.index({ organizationId: 1, createdAt: -1 });
auditLogSchema.index({ applicationId: 1, createdAt: -1 });

export const AuditLog = model<AuditLogDocument>('AuditLog', auditLogSchema);

