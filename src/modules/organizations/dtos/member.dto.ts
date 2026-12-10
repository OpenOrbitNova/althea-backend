import { z } from 'zod';

export const AddMemberSchema = z.object({
  email: z
    .string({ required_error: 'Email is required' })
    .trim()
    .toLowerCase()
    .email('Please enter a valid email address'),
  role: z.enum(['ADMIN', 'DEVELOPER', 'VIEWER'], {
    errorMap: () => ({ message: "Role must be 'ADMIN', 'DEVELOPER', or 'VIEWER'" }),
  }),
});

export type AddMemberInput = z.infer<typeof AddMemberSchema>;

export const UpdateMemberRoleSchema = z.object({
  role: z.enum(['ADMIN', 'DEVELOPER', 'VIEWER'], {
    errorMap: () => ({ message: "Role must be 'ADMIN', 'DEVELOPER', or 'VIEWER'" }),
  }),
});

export type UpdateMemberRoleInput = z.infer<typeof UpdateMemberRoleSchema>;

