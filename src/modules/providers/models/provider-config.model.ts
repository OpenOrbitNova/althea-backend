import { Schema, model, Document, Types } from 'mongoose';

export interface IApplicationProviderConfiguration {
  _id: Types.ObjectId;
  applicationId: Types.ObjectId;
  provider: string;
  clientId: string;
  encryptedClientSecret: string;
  scopes: string[];
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationProviderConfigDocument = IApplicationProviderConfiguration &
  Document<Types.ObjectId>;

const applicationProviderConfigSchema = new Schema<ApplicationProviderConfigDocument>(
  {
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: true,
      index: true,
    },
    provider: {
      type: String,
      required: [true, 'Provider name is required'],
      uppercase: true,
      trim: true,
    },
    clientId: {
      type: String,
      required: [true, 'Client ID is required'],
      trim: true,
    },
    encryptedClientSecret: {
      type: String,
      required: [true, 'Encrypted client secret is required'],
      trim: true,
    },
    scopes: {
      type: [String],
      default: [],
    },
    enabled: {
      type: Boolean,
      default: true,
    },
  },
  {
    timestamps: true,
    collection: 'application_provider_configurations',
    toJSON: {
      virtuals: true,
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.encryptedClientSecret;
        delete ret.__v;
        ret.id = ret._id?.toString();
        ret.configured = true;
        return ret;
      },
    },
  },
);

// Virtual property indicating configuration existence
applicationProviderConfigSchema.virtual('configured').get(function (this: IApplicationProviderConfiguration) {
  return Boolean(this.encryptedClientSecret);
});

// Compound unique index ensuring an application has at most one configuration per provider
applicationProviderConfigSchema.index({ applicationId: 1, provider: 1 }, { unique: true });

export const ApplicationProviderConfiguration = model<ApplicationProviderConfigDocument>(
  'ApplicationProviderConfiguration',
  applicationProviderConfigSchema,
);

