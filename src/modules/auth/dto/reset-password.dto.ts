import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';

export const resetPasswordSchema = z.object({
  token: z.string().trim().min(1).max(256),
  newPassword: z.string().min(8).max(128),
});

export class ResetPasswordDto extends createZodDto(resetPasswordSchema) {}
