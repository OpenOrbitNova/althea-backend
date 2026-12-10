import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationUserStatus = 'ACTIVE' | 'SUSPENDED' | 'REVOKED';

export interface IApplicationUserIdentity {
  provider: 'google' | 'github' | string;
  providerUserId: string;
  email?: string;
  profile?: Record<string, unknown>;
  linkedAt: Date;
}

export interface IApplicationUserProfile {
  firstName?: string;
  lastName?: string;
  displayName?: string;
  avatarUrl?: string;
}

export interface IApplicationUser {
  _id: Types.ObjectId;
  applicationId: Types.ObjectId;
  organizationId: Types.ObjectId;
  email: string;
  passwordHash?: string;
  authMethods: string[];
  identities: IApplicationUserIdentity[];
  profile: IApplicationUserProfile;
  status: ApplicationUserStatus;
  roles: string[];
  emailVerified: boolean;
  metadata?: Record<string, unknown>;
  lastLoginAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationUserDocument = IApplicationUser & Document<Types.ObjectId>;

const identitySchema = new Schema<IApplicationUserIdentity>(
  {
    provider: { type: String, required: true },
    providerUserId: { type: String, required: true },
    email: { type: String, lowercase: true, trim: true },
    profile: { type: Schema.Types.Mixed, default: {} },
    linkedAt: { type: Date, default: Date.now },
  },
  { _id: false },
);

const applicationUserSchema = new Schema<ApplicationUserDocument>(
  {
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
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
    },
    passwordHash: {
      type: String,
      default: undefined,
    },
    authMethods: {
      type: [String],
      default: ['PASSWORD'],
    },
    identities: {
      type: [identitySchema],
      default: [],
    },
    profile: {
      firstName: { type: String, trim: true },
      lastName: { type: String, trim: true },
      displayName: { type: String, trim: true },
      avatarUrl: { type: String, trim: true },
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'SUSPENDED', 'REVOKED'],
      default: 'ACTIVE',
      required: true,
      index: true,
    },
    roles: {
      type: [String],
      default: ['user'],
    },
    emailVerified: {
      type: Boolean,
      default: false,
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
    collection: 'application_users',
  },
);

// Compound unique index ensuring one user record per email per application
applicationUserSchema.index({ applicationId: 1, email: 1 }, { unique: true });

// Sparse index for social identities lookup per application
applicationUserSchema.index(
  { applicationId: 1, 'identities.provider': 1, 'identities.providerUserId': 1 },
  { sparse: true },
);

applicationUserSchema.index({ applicationId: 1, status: 1 });

export const ApplicationUser = model<ApplicationUserDocument>(
  'ApplicationUser',
  applicationUserSchema,
);
