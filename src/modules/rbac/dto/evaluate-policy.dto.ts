import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { PERMISSION_CODE_PATTERN, RBAC_FIELD_LIMITS } from '../rbac.constants';

export const evaluatePolicySchema = z.object({
  userId: z.string().uuid(),
  permissionCode: z
    .string()
    .trim()
    .min(1)
    .max(RBAC_FIELD_LIMITS.PERMISSION_CODE_MAX)
    .regex(PERMISSION_CODE_PATTERN, 'Permission code must match resource:action format'),
  targetUserId: z.string().uuid().optional(),
});

export class EvaluatePolicyDto extends createZodDto(evaluatePolicySchema) {}
