import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationSessionStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED';

export interface IApplicationSession {
  _id: Types.ObjectId;
  sessionId: string;
  userId: Types.ObjectId;
  organizationId: Types.ObjectId;
  applicationId: Types.ObjectId;
  status: ApplicationSessionStatus;
  ipAddress?: string;
  userAgent?: string;
  device?: string;
  createdAt: Date;
  lastActiveAt: Date;
  expiresAt: Date;
  revokedAt?: Date;
  revokedReason?: string;
}

export type ApplicationSessionDocument = IApplicationSession & Document<Types.ObjectId>;

const applicationSessionSchema = new Schema<ApplicationSessionDocument>(
  {
    sessionId: {
      type: String,
      required: [true, 'Session ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: true,
      index: true,
    },
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: true,
      index: true,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'REVOKED', 'EXPIRED'],
      default: 'ACTIVE',
      required: true,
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
    device: {
      type: String,
      trim: true,
    },
    lastActiveAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: true,
    },
    revokedAt: {
      type: Date,
    },
    revokedReason: {
      type: String,
      trim: true,
    },
  },
  {
    timestamps: true,
    collection: 'application_sessions',
  },
);

applicationSessionSchema.index({ applicationId: 1, userId: 1 });
applicationSessionSchema.index({ organizationId: 1, userId: 1 });

export const ApplicationSession = model<ApplicationSessionDocument>(
  'ApplicationSession',
  applicationSessionSchema,
);

