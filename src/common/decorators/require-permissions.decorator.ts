import { SetMetadata, type CustomDecorator } from '@nestjs/common';
import { METADATA_KEYS } from '../constants/auth.constants';
import type { PermissionCode } from '../constants/rbac.constants';

export const RequirePermissions = (
  ...permissions: readonly PermissionCode[]
): CustomDecorator<string> => SetMetadata(METADATA_KEYS.REQUIRED_PERMISSIONS, permissions);
