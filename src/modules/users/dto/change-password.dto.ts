import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { USERS_FIELD_LIMITS } from '../users.constants';

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(USERS_FIELD_LIMITS.PASSWORD_MAX).optional(),
  newPassword: z
    .string()
    .min(USERS_FIELD_LIMITS.PASSWORD_MIN)
    .max(USERS_FIELD_LIMITS.PASSWORD_MAX),
});

export class ChangePasswordDto extends createZodDto(changePasswordSchema) {}
