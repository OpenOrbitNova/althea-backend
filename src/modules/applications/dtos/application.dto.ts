import { z } from 'zod';

export const AuthMethodSchema = z.enum(['PASSWORD', 'GOOGLE', 'GITHUB']);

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

