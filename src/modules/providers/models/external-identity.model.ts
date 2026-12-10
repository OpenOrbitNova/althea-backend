import { Schema, model, Document, Types } from 'mongoose';

export interface IExternalIdentity {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  provider: string;
  providerUserId: string;
  providerEmail?: string;
  profile?: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
}

export type ExternalIdentityDocument = IExternalIdentity & Document<Types.ObjectId>;

const externalIdentitySchema = new Schema<ExternalIdentityDocument>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    provider: {
      type: String,
      required: [true, 'Provider name is required'],
      uppercase: true,
      trim: true,
    },
    providerUserId: {
      type: String,
      required: [true, 'Provider user ID is required'],
      trim: true,
    },
    providerEmail: {
      type: String,
      lowercase: true,
      trim: true,
    },
    profile: {
      type: Schema.Types.Mixed,
      default: {},
    },
  },
  {
    timestamps: true,
    collection: 'external_identities',
  },
);

// Compound unique index ensuring each external provider account maps to exactly one identity
externalIdentitySchema.index({ provider: 1, providerUserId: 1 }, { unique: true });

export const ExternalIdentity = model<ExternalIdentityDocument>(
  'ExternalIdentity',
  externalIdentitySchema,
);

