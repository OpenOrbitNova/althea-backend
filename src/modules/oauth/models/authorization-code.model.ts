import { Schema, model, Document, Types } from 'mongoose';

export interface IAuthorizationCode {
  _id: Types.ObjectId;
  codeHash: string;
  clientId: string;
  applicationId: Types.ObjectId;
  organizationId?: Types.ObjectId;
  userId: Types.ObjectId;
  sessionId: string;
  transactionId?: string;
  redirectUri: string;
  scopes: string[];
  codeChallenge?: string;
  codeChallengeMethod?: string;
  expiresAt: Date;
  consumedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface IAuthorizationCodeMethods {
  isExpired(): boolean;
  isConsumed(): boolean;
}

export type AuthorizationCodeDocument = IAuthorizationCode &
  IAuthorizationCodeMethods &
  Document<Types.ObjectId>;

const authorizationCodeSchema = new Schema<AuthorizationCodeDocument, unknown, IAuthorizationCodeMethods>(
  {
    codeHash: {
      type: String,
      required: [true, 'codeHash is required'],
      unique: true,
      index: true,
      trim: true,
    },
    clientId: {
      type: String,
      required: [true, 'clientId is required'],
      index: true,
      trim: true,
    },
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: [true, 'applicationId is required'],
      index: true,
    },
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      index: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'userId is required'],
      index: true,
    },
    sessionId: {
      type: String,
      required: [true, 'sessionId is required'],
      index: true,
      trim: true,
    },
    transactionId: {
      type: String,
      index: true,
      trim: true,
    },
    redirectUri: {
      type: String,
      required: [true, 'redirectUri is required'],
      trim: true,
    },
    scopes: {
      type: [String],
      required: [true, 'scopes are required'],
      default: ['openid'],
    },
    codeChallenge: {
      type: String,
      trim: true,
    },
    codeChallengeMethod: {
      type: String,
      enum: ['S256', 'plain'],
      default: 'S256',
    },
    expiresAt: {
      type: Date,
      required: [true, 'expiresAt is required'],
    },
    consumedAt: {
      type: Date,
      default: null,
      index: true,
    },
  },
  {
    timestamps: true,
  },
);

// MongoDB TTL index: automatically purge expired codes after expiration
authorizationCodeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// Compound indexes for fast security lookups
authorizationCodeSchema.index({ clientId: 1, userId: 1 });
authorizationCodeSchema.index({ transactionId: 1, consumedAt: 1 });

authorizationCodeSchema.methods.isExpired = function (): boolean {
  return Date.now() > this.expiresAt.getTime();
};

authorizationCodeSchema.methods.isConsumed = function (): boolean {
  return this.consumedAt !== null && this.consumedAt !== undefined;
};

export const AuthorizationCode = model<AuthorizationCodeDocument>(
  'AuthorizationCode',
  authorizationCodeSchema,
);
