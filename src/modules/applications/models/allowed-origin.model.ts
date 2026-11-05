import { Schema, model, Document, Types } from 'mongoose';

export interface IApplicationAllowedOrigin {
  _id: Types.ObjectId;
  applicationId: Types.ObjectId;
  origin: string;
  createdAt: Date;
}

export type ApplicationAllowedOriginDocument = IApplicationAllowedOrigin & Document<Types.ObjectId>;

const allowedOriginSchema = new Schema<ApplicationAllowedOriginDocument>(
  {
    applicationId: {
      type: Schema.Types.ObjectId,
      ref: 'Application',
      required: true,
      index: true,
    },
    origin: {
      type: String,
      required: [true, 'Allowed origin is required'],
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
    collection: 'application_allowed_origins',
  },
);

// Compound unique index ensuring each origin is unique per application
allowedOriginSchema.index({ applicationId: 1, origin: 1 }, { unique: true });

export const ApplicationAllowedOrigin = model<ApplicationAllowedOriginDocument>(
  'ApplicationAllowedOrigin',
  allowedOriginSchema,
);

