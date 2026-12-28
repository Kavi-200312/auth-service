import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { RBAC_FIELD_LIMITS } from '../rbac.constants';

export const setUserRolesSchema = z.object({
  roleIds: z
    .array(z.string().uuid())
    .max(RBAC_FIELD_LIMITS.MAX_ROLES_PER_USER)
    .transform((ids) => Array.from(new Set(ids))),
});

export class SetUserRolesDto extends createZodDto(setUserRolesSchema) {}
