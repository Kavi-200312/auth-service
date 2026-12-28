import { SetMetadata, type CustomDecorator } from '@nestjs/common';
import { METADATA_KEYS } from '../constants/auth.constants';
import type { RateLimitConfig } from '../types/auth.types';

export const RateLimit = (config: RateLimitConfig): CustomDecorator<string> =>
  SetMetadata(METADATA_KEYS.RATE_LIMIT, config);
