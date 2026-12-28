import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { RBAC_FIELD_LIMITS } from '../rbac.constants';
import { roleGrantSchema } from './create-role.dto';

export const setRolePermissionsSchema = z.object({
  grants: z.array(roleGrantSchema).max(RBAC_FIELD_LIMITS.MAX_GRANTS_PER_ROLE),
});

export class SetRolePermissionsDto extends createZodDto(setRolePermissionsSchema) {}
