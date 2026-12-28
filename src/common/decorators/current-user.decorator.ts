import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import { ERROR_CODES } from '../constants/error.constants';
import { AppException } from '../errors/app.exception';
import type { AuthenticatedUser, RequestWithUser } from '../types/auth.types';

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AuthenticatedUser => {
    const request = ctx.switchToHttp().getRequest<RequestWithUser>();
    if (!request.user) {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }
    return request.user;
  },
);
