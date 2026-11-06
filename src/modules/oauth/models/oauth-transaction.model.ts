import { Schema, model, Document, Types } from 'mongoose';

export type AuthenticationStatus = 'PENDING' | 'AUTHENTICATING' | 'AUTHENTICATED' | 'FAILED';
export type AuthorizationStatus = 'PENDING' | 'AUTHORIZED' | 'COMPLETED' | 'EXPIRED' | 'CANCELLED';
export type CodeChallengeMethod = 'S256' | 'plain';

export interface IOAuthTransaction {
  _id: Types.ObjectId;
  transactionId: string;
  clientId: string;
  applicationId: Types.ObjectId;
  organizationId?: Types.ObjectId;
  userId?: Types.ObjectId;
  redirectUri: string;
  responseType: string;
  scopes: string[];
  state?: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256' | 'plain';
  nonce?: string;
  authenticationStatus: AuthenticationStatus;
  authorizationStatus: AuthorizationStatus;
  createdAt: Date;
  expiresAt: Date;
  completedAt?: Date;
}

export type OAuthTransactionDocument = IOAuthTransaction & Document<Types.ObjectId>;

const oauthTransactionSchema = new Schema<OAuthTransactionDocument>(
  {
    transactionId: {
      type: String,
      required: [true, 'Transaction ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    clientId: {
      type: String,
      required: [true, 'Client ID is required'],
      index: true,
      trim: true,
    },
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: [true, 'Application ID is required'],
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
      index: true,
    },
    redirectUri: {
      type: String,
      required: [true, 'Redirect URI is required'],
      trim: true,
    },
    responseType: {
      type: String,
      required: [true, 'Response type is required'],
      default: 'code',
      trim: true,
    },
    scopes: {
      type: [String],
      default: ['openid'],
      required: true,
    },
    state: {
      type: String,
      trim: true,
    },
    codeChallenge: {
      type: String,
      trim: true,
    },
    codeChallengeMethod: {
      type: String,
      enum: ['S256', 'plain'],
    },
    nonce: {
      type: String,
      trim: true,
    },
    authenticationStatus: {
      type: String,
      enum: ['PENDING', 'AUTHENTICATING', 'AUTHENTICATED', 'FAILED'],
      default: 'PENDING',
      required: true,
      index: true,
    },
    authorizationStatus: {
      type: String,
      enum: ['PENDING', 'AUTHORIZED', 'COMPLETED', 'EXPIRED', 'CANCELLED'],
      default: 'PENDING',
      required: true,
      index: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expireAfterSeconds: 0 }, // Automatic TTL cleanup of expired transactions
    },
    completedAt: {
      type: Date,
    },
    createdAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: true },
    collection: 'oauth_transactions',
  },
);

// Compound index for lookup by clientId and transactionId
oauthTransactionSchema.index({ clientId: 1, transactionId: 1 });

export const OAuthTransaction = model<OAuthTransactionDocument>(
  'OAuthTransaction',
  oauthTransactionSchema,
);

