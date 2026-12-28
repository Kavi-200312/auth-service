import { z } from 'zod';
import { MAIL_PROVIDERS } from '../common/constants/auth.constants';

const normalizePem = (value: string): string => value.replace(/\\n/g, '\n').trim();

const optionalNonEmptyString = z.preprocess(
  (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
  z.string().min(1).optional(),
);

export const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z
      .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
      .default('info'),

    DATABASE_URL: z
      .string()
      .min(1, 'DATABASE_URL is required')
      .refine(
        (value) => value.startsWith('postgresql://') || value.startsWith('postgres://'),
        'DATABASE_URL must be a PostgreSQL connection URL',
      ),
    REDIS_URL: z
      .string()
      .min(1, 'REDIS_URL is required')
      .refine(
        (value) => value.startsWith('redis://') || value.startsWith('rediss://'),
        'REDIS_URL must be a Redis connection URL',
      ),

    CORS_ALLOWED_ORIGINS: z
      .string()
      .default('http://localhost:3000')
      .transform((value) =>
        value
          .split(',')
          .map((origin) => origin.trim())
          .filter((origin) => origin.length > 0),
      )
      .refine((origins) => origins.length > 0, 'CORS_ALLOWED_ORIGINS must include at least one origin'),
    APP_BASE_URL: z.string().url().default('http://localhost:3000'),

    JWT_KEY_ID: z.string().min(1, 'JWT_KEY_ID is required'),
    JWT_PRIVATE_KEY_PEM: z.string().min(1, 'JWT_PRIVATE_KEY_PEM is required').transform(normalizePem),
    JWT_PUBLIC_KEY_PEM: z.string().min(1, 'JWT_PUBLIC_KEY_PEM is required').transform(normalizePem),
    JWT_PREVIOUS_KEY_ID: optionalNonEmptyString,
    JWT_PREVIOUS_PUBLIC_KEY_PEM: z.preprocess(
      (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
      z.string().min(1).transform(normalizePem).optional(),
    ),
    JWT_ISSUER: z.string().min(1).default('http://localhost:3000'),
    JWT_AUDIENCE: z.string().min(1).default('auth-service-clients'),

    MAIL_PROVIDER: z
      .enum([MAIL_PROVIDERS.MAILPIT, MAIL_PROVIDERS.RESEND, MAIL_PROVIDERS.MEMORY])
      .default(MAIL_PROVIDERS.MAILPIT),
    MAIL_FROM: z.string().min(1).default('no-reply@auth.local'),
    SMTP_HOST: z.string().min(1).default('localhost'),
    SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(1025),
    RESEND_API_KEY: optionalNonEmptyString,

    GOOGLE_CLIENT_ID: optionalNonEmptyString,
    GOOGLE_CLIENT_SECRET: optionalNonEmptyString,
    GOOGLE_REDIRECT_URI: z.preprocess(
      (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
      z.string().url().optional(),
    ),
    GITHUB_CLIENT_ID: optionalNonEmptyString,
    GITHUB_CLIENT_SECRET: optionalNonEmptyString,
    GITHUB_REDIRECT_URI: z.preprocess(
      (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
      z.string().url().optional(),
    ),
    OIDC_SUCCESS_REDIRECT_URL: z.preprocess(
      (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
      z.string().url().optional(),
    ),
  })
  .superRefine((data, ctx) => {
    if (data.MAIL_PROVIDER === MAIL_PROVIDERS.RESEND && !data.RESEND_API_KEY) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['RESEND_API_KEY'],
        message: 'RESEND_API_KEY is required when MAIL_PROVIDER is resend',
      });
    }

    const hasPrevKid = Boolean(data.JWT_PREVIOUS_KEY_ID);
    const hasPrevKey = Boolean(data.JWT_PREVIOUS_PUBLIC_KEY_PEM);
    if (hasPrevKid !== hasPrevKey) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [hasPrevKid ? 'JWT_PREVIOUS_PUBLIC_KEY_PEM' : 'JWT_PREVIOUS_KEY_ID'],
        message: 'JWT_PREVIOUS_KEY_ID and JWT_PREVIOUS_PUBLIC_KEY_PEM must both be set together',
      });
    }
  });

export type EnvConfig = z.infer<typeof envSchema>;

export function parseEnv(raw: Record<string, unknown>): EnvConfig {
  const result = envSchema.safeParse(raw);
  if (!result.success) {
    const formatted = result.error.issues
      .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid environment configuration: ${formatted}`);
  }
  return result.data;
}
