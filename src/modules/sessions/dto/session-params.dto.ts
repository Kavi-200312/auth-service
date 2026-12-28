import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';

export const sessionIdParamSchema = z.object({
  sessionId: z.string().uuid('sessionId must be a valid UUID'),
});

export class SessionIdParamDto extends createZodDto(sessionIdParamSchema) {}
