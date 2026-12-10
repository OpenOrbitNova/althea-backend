import { z } from 'zod';

export const AuthMethodSchema = z.enum(['PASSWORD', 'GOOGLE', 'GITHUB']);

export const HostedLoginLayoutSchema = z.enum(['CARD_CENTERED', 'SPLIT_LEFT', 'SPLIT_RIGHT', 'MINIMAL']);
export const HostedLoginThemeSchema = z.enum(['DARK', 'LIGHT', 'MIDNIGHT', 'EMERALD', 'SUNSET', 'CUSTOM']);

const HexColorRegex = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

export const ApplicationCustomColorsSchema = z.object({
  primaryColor: z.string().trim().regex(HexColorRegex, 'Invalid hex color').optional().or(z.literal('')),
  backgroundColor: z.string().trim().regex(HexColorRegex, 'Invalid hex color').optional().or(z.literal('')),
  cardBackgroundColor: z.string().trim().regex(HexColorRegex, 'Invalid hex color').optional().or(z.literal('')),
  textColor: z.string().trim().regex(HexColorRegex, 'Invalid hex color').optional().or(z.literal('')),
  accentColor: z.string().trim().regex(HexColorRegex, 'Invalid hex color').optional().or(z.literal('')),
  borderRadius: z.enum(['none', 'sm', 'md', 'lg', 'full']).optional(),
});

export const ThemePresetSchema = z.object({
  id: z.string().trim().min(1, 'Theme preset ID is required').max(50),
  name: z.string().trim().min(1, 'Theme preset name is required').max(100),
  theme: HostedLoginThemeSchema.default('DARK'),
  customColors: ApplicationCustomColorsSchema.optional(),
  isDefault: z.boolean().optional(),
});

export type ThemePresetInput = z.infer<typeof ThemePresetSchema>;

export const ApplicationBrandingSchema = z.object({
  logoUrl: z.string().trim().max(200000, 'Logo URL or data URI too long').optional().or(z.literal('')),
  tagline: z.string().trim().max(200, 'Tagline must not exceed 200 characters').optional().or(z.literal('')),
  subtext: z.string().trim().max(1000, 'Subtext must not exceed 1000 characters').optional().or(z.literal('')),
  bulletPoints: z.array(z.string().trim().max(200)).max(10).optional(),
  showcaseMarkdown: z.string().trim().max(5000, 'Showcase Markdown must not exceed 5000 characters').optional().or(z.literal('')),
  layout: HostedLoginLayoutSchema.default('CARD_CENTERED'),
  theme: HostedLoginThemeSchema.default('DARK'),
  customColors: ApplicationCustomColorsSchema.optional(),
  defaultThemeId: z.string().trim().max(50).optional().or(z.literal('')),
  themes: z.array(ThemePresetSchema).max(20).optional(),
});

export type ApplicationBrandingInput = z.infer<typeof ApplicationBrandingSchema>;

export const CreateApplicationSchema = z.object({
  name: z
    .string()
    .trim()
    .min(2, 'Application name must be at least 2 characters')
    .max(100, 'Application name must not exceed 100 characters'),
  description: z
    .string()
    .trim()
    .max(500, 'Description must not exceed 500 characters')
    .optional(),
  authMethods: z
    .array(AuthMethodSchema)
    .min(1, 'At least one authentication method must be enabled')
    .default(['PASSWORD']),
  branding: ApplicationBrandingSchema.partial().optional(),
});

export type CreateApplicationInput = z.infer<typeof CreateApplicationSchema>;

export const UpdateApplicationSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2, 'Application name must be at least 2 characters')
      .max(100, 'Application name must not exceed 100 characters')
      .optional(),
    description: z
      .string()
      .trim()
      .max(500, 'Description must not exceed 500 characters')
      .optional(),
    authMethods: z
      .array(AuthMethodSchema)
      .min(1, 'At least one authentication method must be enabled')
      .optional(),
    branding: ApplicationBrandingSchema.partial().optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: 'At least one field must be provided for update',
  });

export type UpdateApplicationInput = z.infer<typeof UpdateApplicationSchema>;

export const AddRedirectUriSchema = z.object({
  uri: z.string().trim().min(1, 'Redirect URI is required'),
});

export type AddRedirectUriInput = z.infer<typeof AddRedirectUriSchema>;

export const AddAllowedOriginSchema = z.object({
  origin: z.string().trim().min(1, 'Allowed origin is required'),
});

export type AddAllowedOriginInput = z.infer<typeof AddAllowedOriginSchema>;

export const UpdateAuthenticationMethodsSchema = z
  .object({
    password: z.boolean().optional(),
    google: z.boolean().optional(),
    github: z.boolean().optional(),
    methods: z
      .object({
        password: z.boolean().optional(),
        google: z.boolean().optional(),
        github: z.boolean().optional(),
      })
      .optional(),
  })
  .refine(
    (data) =>
      data.password !== undefined ||
      data.google !== undefined ||
      data.github !== undefined ||
      (data.methods !== undefined && Object.keys(data.methods).length > 0),
    { message: 'At least one authentication method setting must be provided' },
  );

export type UpdateAuthenticationMethodsInput = z.infer<
  typeof UpdateAuthenticationMethodsSchema
>;

