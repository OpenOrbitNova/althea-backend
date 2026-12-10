import { Schema, model, Document, Types } from 'mongoose';

export interface IOAuthConsent {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  applicationId: Types.ObjectId;
  organizationId: Types.ObjectId;
  scopes: string[];
  consentedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type OAuthConsentDocument = IOAuthConsent & Document<Types.ObjectId>;

const oauthConsentSchema = new Schema<OAuthConsentDocument>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'User ID is required'],
      index: true,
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
      required: [true, 'Organization ID is required'],
      index: true,
    },
    scopes: {
      type: [String],
      required: true,
      default: ['openid'],
    },
    consentedAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
  },
  {
    timestamps: true,
    collection: 'oauth_consents',
  },
);

// Compound index to guarantee uniqueness per user and application
oauthConsentSchema.index({ userId: 1, applicationId: 1 }, { unique: true });

export const OAuthConsent = model<OAuthConsentDocument>('OAuthConsent', oauthConsentSchema);

