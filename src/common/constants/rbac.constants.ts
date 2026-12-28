export const SCOPE_CODES = {
  OWN: 'own',
  TEAM: 'team',
  ALL: 'all',
} as const;

export type ScopeCode = (typeof SCOPE_CODES)[keyof typeof SCOPE_CODES];

export const ROLE_NAMES = {
  USER: 'user',
  MANAGER: 'manager',
  ADMIN: 'admin',
} as const;

export type RoleName = (typeof ROLE_NAMES)[keyof typeof ROLE_NAMES];

export const PERMISSION_CODES = {
  USERS_READ: 'users:read',
  USERS_WRITE: 'users:write',
  SESSIONS_READ: 'sessions:read',
  SESSIONS_REVOKE: 'sessions:revoke',
  ROLES_MANAGE: 'roles:manage',
  AUDIT_READ: 'audit:read',
} as const;

export type PermissionCode = (typeof PERMISSION_CODES)[keyof typeof PERMISSION_CODES];

export const PERMISSION_EFFECT = {
  ALLOW: 'allow',
  DENY: 'deny',
} as const;

export type PermissionEffect = (typeof PERMISSION_EFFECT)[keyof typeof PERMISSION_EFFECT];
