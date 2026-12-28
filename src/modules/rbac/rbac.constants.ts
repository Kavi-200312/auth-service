export const EVALUATION_MODE = {
  BUILT_IN: 'built_in',
  EXTERNAL: 'external',
} as const;

export type EvaluationMode = (typeof EVALUATION_MODE)[keyof typeof EVALUATION_MODE];

export const EVALUATION_REASON = {
  GRANTED: 'granted',
  NO_GRANT: 'no_grant',
  EXPLICIT_DENY: 'explicit_deny',
  SCOPE_DENIED: 'scope_denied',
  EXTERNAL_SCOPE_DEFERRED: 'external_scope_deferred',
} as const;

export type EvaluationReason = (typeof EVALUATION_REASON)[keyof typeof EVALUATION_REASON];

export const RBAC_CACHE_INVALIDATION_BATCH_SIZE = 500;

export const RBAC_FIELD_LIMITS = {
  SCOPE_CODE_MAX: 50,
  ROLE_NAME_MAX: 64,
  PERMISSION_CODE_MAX: 100,
  TEAM_NAME_MAX: 100,
  DESCRIPTION_MAX: 255,
  MIN_RANK: 1,
  MAX_GRANTS_PER_ROLE: 200,
  MAX_ROLES_PER_USER: 50,
  MAX_MEMBERS_PER_TEAM: 1000,
} as const;

export const SCOPE_CODE_PATTERN = /^[a-z][a-z0-9_]*$/;
export const ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]*$/;
export const PERMISSION_CODE_PATTERN = /^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$/;
