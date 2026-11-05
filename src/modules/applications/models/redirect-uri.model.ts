import { Schema, model, Document, Types } from 'mongoose';

export interface IApplicationRedirectUri {
  _id: Types.ObjectId;
  applicationId: Types.ObjectId;
  uri: string;
  createdAt: Date;
}

export type ApplicationRedirectUriDocument = IApplicationRedirectUri & Document<Types.ObjectId>;

const redirectUriSchema = new Schema<ApplicationRedirectUriDocument>(
  {
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: true,
      index: true,
    },
    uri: {
      type: String,
      required: [true, 'Redirect URI is required'],
      trim: true,
    },
    createdAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'application_redirect_uris',
  },
);

// Compound unique index ensuring each URI is added to an application only once
redirectUriSchema.index({ applicationId: 1, uri: 1 }, { unique: true });

export const ApplicationRedirectUri = model<ApplicationRedirectUriDocument>(
  'ApplicationRedirectUri',
  redirectUriSchema,
);

