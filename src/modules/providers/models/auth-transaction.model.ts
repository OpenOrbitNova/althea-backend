import { Schema, model, Document, Types } from 'mongoose';

export interface IAuthTransaction {
  _id: Types.ObjectId;
  state: string;
  nonce: string;
  provider: string;
  applicationId: Types.ObjectId;
  oauthTransactionId?: string;
  redirectUri?: string;
  consumed: boolean;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type AuthTransactionDocument = IAuthTransaction & Document<Types.ObjectId>;

const authTransactionSchema = new Schema<AuthTransactionDocument>(
  {
    state: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    nonce: {
      type: String,
      required: true,
    },
    provider: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
    },
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: true,
      index: true,
    },
    oauthTransactionId: {
      type: String,
      trim: true,
      index: true,
    },
    redirectUri: {
      type: String,
      trim: true,
    },
    consumed: {
      type: Boolean,
      default: false,
      index: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expires: 0 }, // TTL index automatically cleans up expired documents
    },
  },
  {
    timestamps: true,
    collection: 'auth_transactions',
  },
);

export const AuthTransaction = model<AuthTransactionDocument>(
  'AuthTransaction',
  authTransactionSchema,
);

