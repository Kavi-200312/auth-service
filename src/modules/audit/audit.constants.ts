import { AUDIT_ACTIONS, type AuditAction } from '../../common/constants/audit.constants';

export const AUDIT_DEFAULT_LIMIT = 50;
export const AUDIT_MAX_LIMIT = 100;
export const AUDIT_MAX_METADATA_DEPTH = 6;

export const AUDIT_COLUMN_LIMITS = {
  IP_ADDRESS: 45,
  USER_AGENT: 512,
  REQUEST_ID: 64,
} as const;

export const AUDIT_ACTION_VALUES = Object.values(AUDIT_ACTIONS) as [
  AuditAction,
  ...AuditAction[],
];

export const AUDIT_SENSITIVE_KEY_TOKENS: readonly string[] = [
  'password',
  'token',
  'codeverifier',
  'secret',
  'authorization',
  'cookie',
  'apikey',
  'privatekey',
];
