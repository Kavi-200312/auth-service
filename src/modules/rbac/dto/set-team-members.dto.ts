import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { RBAC_FIELD_LIMITS } from '../rbac.constants';

export const setTeamMembersSchema = z.object({
  userIds: z
    .array(z.string().uuid())
    .max(RBAC_FIELD_LIMITS.MAX_MEMBERS_PER_TEAM)
    .transform((ids) => Array.from(new Set(ids))),
});

export class SetTeamMembersDto extends createZodDto(setTeamMembersSchema) {}
