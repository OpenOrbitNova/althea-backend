import { Schema, model, Document, Types } from 'mongoose';

export type CodeChallengeMethod = 'S256' | 'plain';

export interface IAuthorizationCode {
  _id: Types.ObjectId;
  codeHash: string;
  clientId: string;
  userId: Types.ObjectId;
  applicationId: Types.ObjectId;
  sessionId: string;
  redirectUri: string;
  scopes: string[];
  codeChallenge?: string;
  codeChallengeMethod?: CodeChallengeMethod;
  expiresAt: Date;
  consumedAt?: Date;
  createdAt: Date;
}

export type AuthorizationCodeDocument = IAuthorizationCode & Document<Types.ObjectId>;

const authorizationCodeSchema = new Schema<AuthorizationCodeDocument>(
  {
    codeHash: {
      type: String,
      required: [true, 'Code hash is required'],
      unique: true,
      index: true,
    },
    clientId: {
      type: String,
      required: [true, 'Client ID is required'],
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
    sessionId: {
      type: String,
      required: [true, 'Session ID is required'],
      trim: true,
    },
    redirectUri: {
      type: String,
      required: [true, 'Redirect URI is required'],
      trim: true,
    },
    scopes: {
      type: [String],
      default: ['openid'],
      required: true,
    },
    codeChallenge: {
      type: String,
      trim: true,
    },
    codeChallengeMethod: {
      type: String,
      enum: ['S256', 'plain'],
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expireAfterSeconds: 0 }, // Automatic TTL cleanup of expired authorization codes
    },
    consumedAt: {
      type: Date,
    },
    createdAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'authorization_codes',
  },
);

// Compound index for authorization queries
authorizationCodeSchema.index({ clientId: 1, userId: 1 });

export const AuthorizationCode = model<AuthorizationCodeDocument>(
  'AuthorizationCode',
  authorizationCodeSchema,
);

