import { SetMetadata } from '@nestjs/common';
import { METADATA_KEYS } from '../constants/auth.constants';

export const SkipRateLimit = (): MethodDecorator & ClassDecorator =>
  SetMetadata(METADATA_KEYS.SKIP_RATE_LIMIT, true);