import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import {
  AUDIT_ACTION_VALUES,
  AUDIT_DEFAULT_LIMIT,
  AUDIT_MAX_LIMIT,
} from '../audit.constants';

export const listAuditLogsSchema = z.object({
  cursor: z
    .string()
    .regex(/^[1-9]\d*$/, 'cursor must be a positive integer string')
    .optional(),
  limit: z.coerce.number().int().min(1).max(AUDIT_MAX_LIMIT).default(AUDIT_DEFAULT_LIMIT),
  action: z.enum(AUDIT_ACTION_VALUES).optional(),
  actorId: z.string().uuid('actorId must be a valid UUID').optional(),
});

export class ListAuditLogsDto extends createZodDto(listAuditLogsSchema) {}
