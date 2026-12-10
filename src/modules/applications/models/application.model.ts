import { Schema, model, Document, Types } from 'mongoose';

export type ApplicationStatus = 'ACTIVE' | 'SUSPENDED' | 'DEACTIVATED' | 'REVOKED';
export type AuthMethod = 'PASSWORD' | 'GOOGLE' | 'GITHUB';
export type ApplicationAccessPolicyType = 'PUBLIC' | 'INVITE_ONLY' | 'DOMAIN_RESTRICTED';
export type HostedLoginLayout = 'CARD_CENTERED' | 'SPLIT_LEFT' | 'SPLIT_RIGHT' | 'MINIMAL';
export type HostedLoginTheme = 'DARK' | 'LIGHT' | 'MIDNIGHT' | 'EMERALD' | 'SUNSET' | 'CUSTOM';

export interface IApplicationCustomColors {
  primaryColor?: string;
  backgroundColor?: string;
  cardBackgroundColor?: string;
  textColor?: string;
  accentColor?: string;
  borderRadius?: 'none' | 'sm' | 'md' | 'lg' | 'full';
}

export interface IThemePreset {
  id: string;
  name: string;
  theme: HostedLoginTheme;
  customColors?: IApplicationCustomColors;
  isDefault?: boolean;
}

export interface IApplicationBranding {
  logoUrl?: string;
  tagline?: string;
  subtext?: string;
  bulletPoints?: string[];
  showcaseMarkdown?: string;
  layout: HostedLoginLayout;
  theme: HostedLoginTheme;
  customColors?: IApplicationCustomColors;
  defaultThemeId?: string;
  themes?: IThemePreset[];
}

export interface IApplicationAccessPolicy {
  type: ApplicationAccessPolicyType;
  allowedDomains?: string[];
}

export interface IApplication {
  _id: Types.ObjectId;
  organizationId: Types.ObjectId;
  name: string;
  slug: string;
  description?: string;
  clientId: string;
  clientSecretHash: string;
  encryptedClientSecret?: string;
  clientSecretRotatedAt?: Date;
  status: ApplicationStatus;
  authMethods: AuthMethod[];
  accessPolicy?: IApplicationAccessPolicy;
  branding?: IApplicationBranding;
  createdAt: Date;
  updatedAt: Date;
}

export type ApplicationDocument = IApplication & Document<Types.ObjectId>;

const applicationSchema = new Schema<ApplicationDocument>(
  {
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: true,
      index: true,
    },
    name: {
      type: String,
      required: [true, 'Application name is required'],
      trim: true,
    },
    slug: {
      type: String,
      required: [true, 'Application slug is required'],
      trim: true,
      lowercase: true,
    },
    description: {
      type: String,
      trim: true,
    },
    clientId: {
      type: String,
      required: [true, 'Client ID is required'],
      unique: true,
      index: true,
      trim: true,
    },
    clientSecretHash: {
      type: String,
      required: [true, 'Client Secret Hash is required'],
    },
    encryptedClientSecret: {
      type: String,
    },
    clientSecretRotatedAt: {
      type: Date,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'SUSPENDED', 'DEACTIVATED', 'REVOKED'],
      default: 'ACTIVE',
      required: true,
      index: true,
    },
    authMethods: {
      type: [String],
      enum: ['PASSWORD', 'GOOGLE', 'GITHUB'],
      default: ['PASSWORD'],
      required: true,
    },
    accessPolicy: {
      type: {
        type: String,
        enum: ['PUBLIC', 'INVITE_ONLY', 'DOMAIN_RESTRICTED'],
        default: 'PUBLIC',
      },
      allowedDomains: {
        type: [String],
        default: [],
      },
    },
    branding: {
      logoUrl: {
        type: String,
        trim: true,
      },
      tagline: {
        type: String,
        trim: true,
      },
      subtext: {
        type: String,
        trim: true,
      },
      bulletPoints: {
        type: [String],
        default: undefined,
      },
      showcaseMarkdown: {
        type: String,
        trim: true,
      },
      layout: {
        type: String,
        enum: ['CARD_CENTERED', 'SPLIT_LEFT', 'SPLIT_RIGHT', 'MINIMAL'],
        default: 'CARD_CENTERED',
      },
      theme: {
        type: String,
        enum: ['DARK', 'LIGHT', 'MIDNIGHT', 'EMERALD', 'SUNSET', 'CUSTOM'],
        default: 'DARK',
      },
      customColors: {
        primaryColor: String,
        backgroundColor: String,
        cardBackgroundColor: String,
        textColor: String,
        accentColor: String,
        borderRadius: {
          type: String,
          enum: ['none', 'sm', 'md', 'lg', 'full'],
          default: 'lg',
        },
      },
      defaultThemeId: {
        type: String,
        trim: true,
      },
      themes: [
        {
          id: {
            type: String,
            required: true,
            trim: true,
          },
          name: {
            type: String,
            required: true,
            trim: true,
          },
          theme: {
            type: String,
            enum: ['DARK', 'LIGHT', 'MIDNIGHT', 'EMERALD', 'SUNSET', 'CUSTOM'],
            default: 'DARK',
          },
          customColors: {
            primaryColor: String,
            backgroundColor: String,
            cardBackgroundColor: String,
            textColor: String,
            accentColor: String,
            borderRadius: {
              type: String,
              enum: ['none', 'sm', 'md', 'lg', 'full'],
              default: 'lg',
            },
          },
          isDefault: {
            type: Boolean,
            default: false,
          },
        },
      ],
    },
  },
  {
    timestamps: true,
    collection: 'applications',
  },
);

// Compound unique index ensuring slugs are unique per organization
applicationSchema.index({ organizationId: 1, slug: 1 }, { unique: true });

export const Application = model<ApplicationDocument>('Application', applicationSchema);

