import { z } from 'zod';

export const userInfoClaimsSchema = z.object({
  sub: z.string().min(1, 'Subject claim (sub) is required'),
  name: z.string().optional(),
  given_name: z.string().optional(),
  family_name: z.string().optional(),
  preferred_username: z.string().optional(),
  picture: z.string().url().optional(),
  email: z.string().email().optional(),
  email_verified: z.boolean().optional(),
});

export type UserInfoClaimsSchema = z.infer<typeof userInfoClaimsSchema>;

