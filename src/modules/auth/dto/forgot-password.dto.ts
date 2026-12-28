import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';

export const forgotPasswordSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(255),
});

export class ForgotPasswordDto extends createZodDto(forgotPasswordSchema) {}
