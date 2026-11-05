import { Schema, model, Document, Types } from 'mongoose';

export type OrganizationRole = 'OWNER' | 'ADMIN' | 'DEVELOPER' | 'VIEWER';

export interface IOrganizationMember {
  _id: Types.ObjectId;
  organizationId: Types.ObjectId;
  userId: Types.ObjectId;
  role: OrganizationRole;
  permissions?: string[];
  createdAt: Date;
  updatedAt: Date;
}

export type OrganizationMemberDocument = IOrganizationMember & Document<Types.ObjectId>;

const organizationMemberSchema = new Schema<OrganizationMemberDocument>(
  {
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: true,
      index: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    role: {
      type: String,
      enum: ['OWNER', 'ADMIN', 'DEVELOPER', 'VIEWER'],
      default: 'VIEWER',
      required: true,
    },
    permissions: {
      type: [String],
      default: [],
    },
  },
  {
    timestamps: true,
    collection: 'organization_members',
  },
);

// Compound unique index ensuring each user is added to an organization only once
organizationMemberSchema.index({ organizationId: 1, userId: 1 }, { unique: true });

export const OrganizationMember = model<OrganizationMemberDocument>(
  'OrganizationMember',
  organizationMemberSchema,
);

