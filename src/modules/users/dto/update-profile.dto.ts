import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { USERS_FIELD_LIMITS } from '../users.constants';

export const updateProfileSchema = z.object({
  displayName: z
    .string()
    .trim()
    .min(USERS_FIELD_LIMITS.DISPLAY_NAME_MIN)
    .max(USERS_FIELD_LIMITS.DISPLAY_NAME_MAX),
});

export class UpdateProfileDto extends createZodDto(updateProfileSchema) {}
