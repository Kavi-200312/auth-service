import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import { USER_STATUS } from '../../../common/constants/auth.constants';

export const updateUserStatusSchema = z.object({
  status: z.enum([USER_STATUS.ACTIVE, USER_STATUS.SUSPENDED]),
});

export class UpdateUserStatusDto extends createZodDto(updateUserStatusSchema) {}
