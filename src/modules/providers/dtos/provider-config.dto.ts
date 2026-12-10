import { z } from 'zod';

export const SaveProviderConfigSchema = z.object({
  clientId: z
    .string({ required_error: 'clientId is required' })
    .trim()
    .min(1, 'clientId cannot be empty')
    .max(500, 'clientId is too long')
    .optional(),
  clientSecret: z
    .string()
    .trim()
    .min(1, 'clientSecret cannot be empty')
    .max(1000, 'clientSecret is too long')
    .optional(),
  scopes: z
    .array(z.string().trim().min(1, 'Scope item cannot be empty'))
    .optional(),
  enabled: z.boolean().optional(),
});

export type SaveProviderConfigInput = z.infer<typeof SaveProviderConfigSchema>;

export interface ProviderConfigResponseDto {
  id: string;
  applicationId: string;
  provider: string;
  clientId: string;
  scopes: string[];
  enabled: boolean;
  configured: boolean;
  createdAt: Date | string;
  updatedAt: Date | string;
}

