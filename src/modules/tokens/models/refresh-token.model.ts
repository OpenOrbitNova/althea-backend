import { Schema, model, Document, Types } from 'mongoose';

export type RefreshTokenStatus = 'ACTIVE' | 'USED' | 'REVOKED';

export interface IRefreshToken {
  _id: Types.ObjectId;
  tokenId: string;
  sessionId: string;
  userId: Types.ObjectId;
  applicationId: Types.ObjectId;
  organizationId?: Types.ObjectId;
  tokenHash: string;
  status: RefreshTokenStatus;
  issuedAt: Date;
  expiresAt: Date;
  lastUsedAt?: Date;
  revokedAt?: Date;
  replacedByTokenId?: string;
  familyId: string;
  createdAt: Date;
}

export type RefreshTokenDocument = IRefreshToken & Document<Types.ObjectId>;

const refreshTokenSchema = new Schema<RefreshTokenDocument>(
  {
    tokenId: {
      type: String,
      required: [true, 'Token ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    sessionId: {
      type: String,
      required: [true, 'Session ID is required'],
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
      required: true,
      index: true,
    },
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      index: true,
    },
    tokenHash: {
      type: String,
      required: [true, 'Token hash is required'],
      unique: true,
      index: true,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'USED', 'REVOKED'],
      default: 'ACTIVE',
      required: true,
      index: true,
    },
    issuedAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: true,
    },
    lastUsedAt: {
      type: Date,
    },
    revokedAt: {
      type: Date,
    },
    replacedByTokenId: {
      type: String,
      trim: true,
    },
    familyId: {
      type: String,
      required: [true, 'Family ID is required for rotation tracking'],
      index: true,
      trim: true,
    },
    createdAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'refresh_tokens',
  },
);

// Indexes for rotation and session lifecycle queries
refreshTokenSchema.index({ familyId: 1, status: 1 });
refreshTokenSchema.index({ userId: 1, applicationId: 1 });

export const RefreshToken = model<RefreshTokenDocument>('RefreshToken', refreshTokenSchema);

