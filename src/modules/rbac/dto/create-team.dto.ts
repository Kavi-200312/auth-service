import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { RBAC_FIELD_LIMITS } from '../rbac.constants';

export const createTeamSchema = z.object({
  name: z.string().trim().min(1).max(RBAC_FIELD_LIMITS.TEAM_NAME_MAX),
  description: z.string().trim().max(RBAC_FIELD_LIMITS.DESCRIPTION_MAX).default(''),
});

export class CreateTeamDto extends createZodDto(createTeamSchema) {}
