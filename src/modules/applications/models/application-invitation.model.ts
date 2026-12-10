import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationInvitationStatus = 'PENDING' | 'ACCEPTED' | 'EXPIRED' | 'REVOKED';

export interface IApplicationInvitation {
  _id: Types.ObjectId;
  applicationId: Types.ObjectId;
  organizationId: Types.ObjectId;
  email: string;
  status: ApplicationInvitationStatus;
  invitedBy?: Types.ObjectId;
  token: string;
  expiresAt: Date;
  acceptedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationInvitationDocument = IApplicationInvitation & Document<Types.ObjectId>;

const applicationInvitationSchema = new Schema<ApplicationInvitationDocument>(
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
      index: true,
    },
    status: {
      type: String,
      enum: ['PENDING', 'ACCEPTED', 'EXPIRED', 'REVOKED'],
      default: 'PENDING',
      required: true,
      index: true,
    },
    invitedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
    },
    token: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: true,
    },
    acceptedAt: {
      type: Date,
    },
  },
  {
    timestamps: true,
    collection: 'application_invitations',
  },
);

applicationInvitationSchema.index({ applicationId: 1, email: 1, status: 1 });

export const ApplicationInvitation = model<ApplicationInvitationDocument>(
  'ApplicationInvitation',
  applicationInvitationSchema,
);

