import type { Prisma } from '@prisma/client';
import {
  AUDIT_MAX_METADATA_DEPTH,
  AUDIT_SENSITIVE_KEY_TOKENS,
} from './audit.constants';

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSensitiveKey(key: string): boolean {
  const normalized = normalizeKey(key);
  return AUDIT_SENSITIVE_KEY_TOKENS.some((token) => normalized.includes(token));
}

function sanitizeValue(
  value: unknown,
  depth: number,
  seen: WeakSet<object>,
): Prisma.InputJsonValue | null | undefined {
  if (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'boolean'
  ) {
    return value;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : String(value);
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value !== 'object') {
    return undefined;
  }
  if (depth >= AUDIT_MAX_METADATA_DEPTH || seen.has(value)) {
    return undefined;
  }

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const sanitizedItems: Array<Prisma.InputJsonValue | null> = [];
      for (const item of value) {
        const sanitized = sanitizeValue(item, depth + 1, seen);
        if (sanitized !== undefined) {
          sanitizedItems.push(sanitized);
        }
      }
      return sanitizedItems;
    }

    const result: Record<string, Prisma.InputJsonValue | null> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(key)) {
        continue;
      }
      const sanitized = sanitizeValue(entry, depth + 1, seen);
      if (sanitized !== undefined) {
        result[key] = sanitized;
      }
    }
    return result;
  } finally {
    seen.delete(value);
  }
}

export function sanitizeAuditMetadata(
  metadata: Readonly<Record<string, unknown>> | undefined,
): Prisma.InputJsonValue {
  if (metadata === undefined) {
    return {};
  }
  const seen = new WeakSet<object>();
  const sanitized = sanitizeValue(metadata, 0, seen);
  if (
    sanitized !== null &&
    sanitized !== undefined &&
    typeof sanitized === 'object' &&
    !Array.isArray(sanitized)
  ) {
    return sanitized;
  }
  return {};
}

export function truncateNullable(value: string | null | undefined, maxLength: number): string | null {
  if (value == null || value.length === 0) {
    return null;
  }
  return value.length > maxLength ? value.slice(0, maxLength) : value;
}
