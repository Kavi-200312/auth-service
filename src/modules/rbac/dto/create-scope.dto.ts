import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { RBAC_FIELD_LIMITS, SCOPE_CODE_PATTERN } from '../rbac.constants';

export const createScopeSchema = z.object({
  code: z
    .string()
    .trim()
    .min(1)
    .max(RBAC_FIELD_LIMITS.SCOPE_CODE_MAX)
    .regex(SCOPE_CODE_PATTERN, 'Scope code must be lowercase snake_case'),
  rank: z.number().int().min(RBAC_FIELD_LIMITS.MIN_RANK),
  description: z.string().trim().max(RBAC_FIELD_LIMITS.DESCRIPTION_MAX).default(''),
});

export class CreateScopeDto extends createZodDto(createScopeSchema) {}
