import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationAccessStatus =
  | 'ACTIVE'
  | 'REVOKED'
  | 'SUSPENDED'
  | 'PENDING_INVITATION';

export interface IApplicationAccess {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  applicationId: Types.ObjectId;
  organizationId: Types.ObjectId;
  status: ApplicationAccessStatus;
  roles: string[];
  metadata: Record<string, unknown>;
  lastLoginAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationAccessDocument = IApplicationAccess & Document<Types.ObjectId>;

const applicationAccessSchema = new Schema<ApplicationAccessDocument>(
  {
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
      required: true,
      index: true,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'REVOKED', 'SUSPENDED', 'PENDING_INVITATION'],
      default: 'ACTIVE',
      required: true,
      index: true,
    },
    roles: {
      type: [String],
      default: ['user'],
    },
    metadata: {
      type: Schema.Types.Mixed,
      default: {},
    },
    lastLoginAt: {
      type: Date,
    },
  },
  {
    timestamps: true,
    collection: 'application_access',
  },
);

// Compound unique index ensuring one access record per user per application
applicationAccessSchema.index({ applicationId: 1, userId: 1 }, { unique: true });
applicationAccessSchema.index({ organizationId: 1, userId: 1 });

export const ApplicationAccess = model<ApplicationAccessDocument>(
  'ApplicationAccess',
  applicationAccessSchema,
);

export const ApplicationUser = ApplicationAccess;
export type ApplicationUserDocument = ApplicationAccessDocument;
export type IApplicationUser = IApplicationAccess;

