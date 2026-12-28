import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { PERMISSION_EFFECT } from '../../../common/constants/rbac.constants';
import {
  PERMISSION_CODE_PATTERN,
  RBAC_FIELD_LIMITS,
  ROLE_NAME_PATTERN,
  SCOPE_CODE_PATTERN,
} from '../rbac.constants';

export const roleGrantSchema = z.object({
  permissionCode: z
    .string()
    .trim()
    .min(1)
    .max(RBAC_FIELD_LIMITS.PERMISSION_CODE_MAX)
    .regex(PERMISSION_CODE_PATTERN, 'Permission code must match resource:action format'),
  effect: z.enum([PERMISSION_EFFECT.ALLOW, PERMISSION_EFFECT.DENY]),
  scopeCode: z
    .string()
    .trim()
    .min(1)
    .max(RBAC_FIELD_LIMITS.SCOPE_CODE_MAX)
    .regex(SCOPE_CODE_PATTERN, 'Scope code must be lowercase snake_case'),
});

export const createRoleSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1)
    .max(RBAC_FIELD_LIMITS.ROLE_NAME_MAX)
    .regex(ROLE_NAME_PATTERN, 'Role name must be lowercase alphanumeric with _ or -'),
  description: z.string().trim().max(RBAC_FIELD_LIMITS.DESCRIPTION_MAX).default(''),
  grants: z.array(roleGrantSchema).max(RBAC_FIELD_LIMITS.MAX_GRANTS_PER_ROLE).default([]),
});

export class CreateRoleDto extends createZodDto(createRoleSchema) {}
