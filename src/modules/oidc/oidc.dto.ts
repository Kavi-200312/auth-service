import { createZodDto } from 'nestjs-zod';
import { z } from 'zod';
import {
  OIDC_CODE_MAX_LENGTH,
  OIDC_ISSUER_MAX_LENGTH,
  OIDC_PROVIDER_VALUES,
  OIDC_STATE_MAX_LENGTH,
} from './oidc.constants';

export const oidcProviderParamSchema = z.object({
  provider: z.enum(OIDC_PROVIDER_VALUES),
});

export class OidcProviderParamDto extends createZodDto(oidcProviderParamSchema) {}

export const oidcCallbackQuerySchema = z.object({
  code: z.string().min(1).max(OIDC_CODE_MAX_LENGTH),
  state: z.string().min(1).max(OIDC_STATE_MAX_LENGTH),
  iss: z.string().min(1).max(OIDC_ISSUER_MAX_LENGTH).optional(),
});

export const oidcTransactionRecordSchema = z.object({
  provider: z.enum(OIDC_PROVIDER_VALUES),
  nonce: z.string().min(1),
  codeVerifier: z.string().min(1),
  txnHash: z.string().regex(/^[0-9a-f]{64}$/),
  createdAt: z.number().int().positive(),
});