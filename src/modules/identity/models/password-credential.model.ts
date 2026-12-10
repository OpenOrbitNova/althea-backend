import { Schema, model, Document, Types } from 'mongoose';
import { hashPassword, verifyPassword } from '../../../infrastructure/crypto';

export interface IPasswordCredential {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  passwordHash: string;
  passwordChangedAt: Date;
  failedAttempts: number;
  lockedUntil?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface PasswordCredentialDocument extends IPasswordCredential, Document<Types.ObjectId> {
  verify(plainPassword: string): Promise<boolean>;
  setPassword(plainPassword: string): Promise<void>;
  isLocked(): boolean;
  recordFailedAttempt(maxAttempts?: number, lockDurationMs?: number): Promise<void>;
  resetFailedAttempts(): Promise<void>;
}

const passwordCredentialSchema = new Schema<PasswordCredentialDocument>(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      unique: true,
      index: true,
    },
    passwordHash: {
      type: String,
      required: true,
    },
    passwordChangedAt: {
      type: Date,
      default: Date.now,
      required: true,
    },
    failedAttempts: {
      type: Number,
      default: 0,
      required: true,
    },
    lockedUntil: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    collection: 'password_credentials',
  },
);

passwordCredentialSchema.methods.verify = async function (
  this: PasswordCredentialDocument,
  plainPassword: string,
): Promise<boolean> {
  return verifyPassword(this.passwordHash, plainPassword);
};

passwordCredentialSchema.methods.setPassword = async function (
  this: PasswordCredentialDocument,
  plainPassword: string,
): Promise<void> {
  this.passwordHash = await hashPassword(plainPassword);
  this.passwordChangedAt = new Date();
  this.failedAttempts = 0;
  this.lockedUntil = undefined;
};

passwordCredentialSchema.methods.isLocked = function (this: PasswordCredentialDocument): boolean {
  if (!this.lockedUntil) return false;
  return this.lockedUntil.getTime() > Date.now();
};

passwordCredentialSchema.methods.recordFailedAttempt = async function (
  this: PasswordCredentialDocument,
  maxAttempts: number = 5,
  lockDurationMs: number = 15 * 60 * 1000, // 15 minutes
): Promise<void> {
  this.failedAttempts += 1;
  if (this.failedAttempts >= maxAttempts) {
    this.lockedUntil = new Date(Date.now() + lockDurationMs);
  }
  await this.save();
};

passwordCredentialSchema.methods.resetFailedAttempts = async function (
  this: PasswordCredentialDocument,
): Promise<void> {
  this.failedAttempts = 0;
  this.lockedUntil = undefined;
  await this.save();
};

export const PasswordCredential = model<PasswordCredentialDocument>(
  'PasswordCredential',
  passwordCredentialSchema,
);
