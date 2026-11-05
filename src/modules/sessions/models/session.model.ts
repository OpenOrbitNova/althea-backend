import { Schema, model, Document, Types } from 'mongoose';

export type SessionStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED';

export interface ISession {
  _id: Types.ObjectId;
  sessionId: string;
  userId: Types.ObjectId;
  applicationId?: Types.ObjectId;
  organizationId?: Types.ObjectId;
  status: SessionStatus;
  ipAddress?: string;
  userAgent?: string;
  device?: string;
  createdAt: Date;
  lastActiveAt: Date;
  expiresAt: Date;
  revokedAt?: Date;
  revokedReason?: string;
}

export type SessionDocument = ISession & Document<Types.ObjectId>;

const sessionSchema = new Schema<SessionDocument>(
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
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      index: true,
    },
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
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
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'sessions',
  },
);

// Compound indexes for fast lookup and user session revocation
sessionSchema.index({ userId: 1, status: 1 });
sessionSchema.index({ applicationId: 1, status: 1 });

export const Session = model<SessionDocument>('Session', sessionSchema);

