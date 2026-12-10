import { Document, Schema, model, Types } from 'mongoose';
import { KeyAlgorithm, KeyStatus, KeyType } from '../types/signing.types';

export interface SigningKeyDocument extends Document {
  _id: Types.ObjectId;
  kid: string;
  algorithm: KeyAlgorithm;
  keyType: KeyType;
  status: KeyStatus;
  publicKey: string;
  privateKeyEncrypted: string;
  createdAt: Date;
  activatedAt?: Date;
  retiringAt?: Date;
  retiredAt?: Date;
  expiresAt?: Date;
  isUsableForSigning(): boolean;
  isUsableForVerification(): boolean;
}

const signingKeySchema = new Schema<SigningKeyDocument>(
  {
    kid: {
      type: String,
      required: true,
      unique: true,
      immutable: true,
      index: true,
    },
    algorithm: {
      type: String,
      required: true,
      default: 'RS256',
      enum: ['RS256'],
    },
    keyType: {
      type: String,
      required: true,
      default: 'RSA',
      enum: ['RSA'],
    },
    status: {
      type: String,
      required: true,
      default: 'GENERATED',
      enum: ['GENERATED', 'ACTIVE', 'RETIRING', 'RETIRED'],
      index: true,
    },
    publicKey: {
      type: String,
      required: true,
    },
    privateKeyEncrypted: {
      type: String,
      required: true,
      select: false, // Critical security: Never returned in normal queries
    },
    createdAt: {
      type: Date,
      default: Date.now,
    },
    activatedAt: {
      type: Date,
    },
    retiringAt: {
      type: Date,
    },
    retiredAt: {
      type: Date,
    },
    expiresAt: {
      type: Date,
    },
  },
  {
    timestamps: false,
    versionKey: false,
  },
);

signingKeySchema.methods.isUsableForSigning = function (): boolean {
  return this.status === 'ACTIVE';
};

signingKeySchema.methods.isUsableForVerification = function (): boolean {
  return this.status === 'ACTIVE' || this.status === 'RETIRING';
};

// Security sanitization: Strip private key parameter unconditionally from JSON representations
signingKeySchema.set('toJSON', {
  transform: (_doc, ret: unknown) => {
    const obj = ret as Record<string, unknown>;
    delete obj.privateKeyEncrypted;
    delete obj.__v;
    return obj;
  },
});

export const SigningKey = model<SigningKeyDocument>('SigningKey', signingKeySchema);
