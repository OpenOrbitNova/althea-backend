import { Schema, model, Document, Types } from 'mongoose';

export type HostedLoginSessionStatus =
  | 'PENDING'
  | 'AUTHENTICATED'
  | 'COMPLETED'
  | 'EXPIRED'
  | 'CANCELLED';

export interface IHostedLoginSession {
  _id: Types.ObjectId;
  sessionId: string;
  applicationId: Types.ObjectId;
  organizationId: Types.ObjectId;
  redirectUri: string;
  state: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256' | 'plain';
  bootstrapToken: string;
  status: HostedLoginSessionStatus;
  authenticatedUserId?: Types.ObjectId;
  createdAt: Date;
  expiresAt: Date;
  completedAt?: Date;
}

export type HostedLoginSessionDocument = IHostedLoginSession & Document<Types.ObjectId>;

const hostedLoginSessionSchema = new Schema<HostedLoginSessionDocument>(
  {
    sessionId: {
      type: String,
      required: true,
      unique: true,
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
      required: true,
      index: true,
    },
    redirectUri: {
      type: String,
      required: true,
    },
    state: {
      type: String,
      required: true,
    },
    codeChallenge: {
      type: String,
    },
    codeChallengeMethod: {
      type: String,
      enum: ['S256', 'plain'],
      default: 'S256',
    },
    bootstrapToken: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    status: {
      type: String,
      enum: ['PENDING', 'AUTHENTICATED', 'COMPLETED', 'EXPIRED', 'CANCELLED'],
      default: 'PENDING',
      required: true,
      index: true,
    },
    authenticatedUserId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expires: 0 },
    },
    completedAt: {
      type: Date,
    },
  },
  {
    timestamps: true,
    collection: 'hosted_login_sessions',
  },
);

export const HostedLoginSession = model<HostedLoginSessionDocument>(
  'HostedLoginSession',
  hostedLoginSessionSchema,
);

