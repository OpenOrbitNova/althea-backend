import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationStatus = 'ACTIVE' | 'SUSPENDED' | 'DEACTIVATED' | 'REVOKED';
export type AuthMethod = 'PASSWORD' | 'GOOGLE' | 'GITHUB';
export type ApplicationAccessPolicyType = 'PUBLIC' | 'INVITE_ONLY' | 'DOMAIN_RESTRICTED';

export interface IApplicationAccessPolicy {
  type: ApplicationAccessPolicyType;
  allowedDomains?: string[];
}

export interface IApplication {
  _id: Types.ObjectId;
  organizationId: Types.ObjectId;
  name: string;
  slug: string;
  description?: string;
  clientId: string;
  clientSecretHash: string;
  clientSecretRotatedAt?: Date;
  status: ApplicationStatus;
  authMethods: AuthMethod[];
  accessPolicy?: IApplicationAccessPolicy;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationDocument = IApplication & Document<Types.ObjectId>;

const applicationSchema = new Schema<ApplicationDocument>(
  {
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: true,
      index: true,
    },
    name: {
      type: String,
      required: [true, 'Application name is required'],
      trim: true,
    },
    slug: {
      type: String,
      required: [true, 'Application slug is required'],
      trim: true,
      lowercase: true,
    },
    description: {
      type: String,
      trim: true,
    },
    clientId: {
      type: String,
      required: [true, 'Client ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    clientSecretHash: {
      type: String,
      required: [true, 'Client Secret Hash is required'],
    },
    clientSecretRotatedAt: {
      type: Date,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'SUSPENDED', 'DEACTIVATED', 'REVOKED'],
      default: 'ACTIVE',
      required: true,
      index: true,
    },
    authMethods: {
      type: [String],
      enum: ['PASSWORD', 'GOOGLE', 'GITHUB'],
      default: ['PASSWORD'],
      required: true,
    },
    accessPolicy: {
      type: {
        type: String,
        enum: ['PUBLIC', 'INVITE_ONLY', 'DOMAIN_RESTRICTED'],
        default: 'PUBLIC',
      },
      allowedDomains: {
        type: [String],
        default: [],
      },
    },
  },
  {
    timestamps: true,
    collection: 'applications',
  },
);

// Compound unique index ensuring slugs are unique per organization
applicationSchema.index({ organizationId: 1, slug: 1 }, { unique: true });

export const Application = model<ApplicationDocument>('Application', applicationSchema);

