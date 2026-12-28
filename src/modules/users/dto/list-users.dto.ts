import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { USER_STATUS } from '../../../common/constants/auth.constants';
import { USERS_PAGINATION } from '../users.constants';

export const listUsersSchema = z.object({
  cursor: z.string().uuid().optional(),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(USERS_PAGINATION.MAX_LIMIT)
    .default(USERS_PAGINATION.DEFAULT_LIMIT),
  status: z.enum([USER_STATUS.ACTIVE, USER_STATUS.SUSPENDED]).optional(),
});

export class ListUsersDto extends createZodDto(listUsersSchema) {}
