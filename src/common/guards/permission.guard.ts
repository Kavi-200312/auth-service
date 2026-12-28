import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { RbacService } from '../../modules/rbac/rbac.service';
import { METADATA_KEYS } from '../constants/auth.constants';
import { ERROR_CODES } from '../constants/error.constants';
import type { PermissionCode } from '../constants/rbac.constants';
import { AppException } from '../errors/app.exception';
import type { RequestWithUser } from '../types/auth.types';

@Injectable()
export class PermissionGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly rbacService: RbacService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const requiredPermissions = this.reflector.getAllAndOverride<
      readonly PermissionCode[] | undefined
    >(METADATA_KEYS.REQUIRED_PERMISSIONS, [context.getHandler(), context.getClass()]);

    if (!requiredPermissions || requiredPermissions.length === 0) {
      return true;
    }

    const request = context.switchToHttp().getRequest<RequestWithUser>();
    if (!request.user) {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    const effectivePermissions = await this.rbacService.getEffectivePermissions(request.user.id);
    const hasAll = requiredPermissions.every((permissionCode) =>
      Object.prototype.hasOwnProperty.call(effectivePermissions, permissionCode),
    );

    if (!hasAll) {
      throw new AppException(ERROR_CODES.ERR_FORBIDDEN);
    }

    request.resolvedScopes = effectivePermissions;
    return true;
  }
}
