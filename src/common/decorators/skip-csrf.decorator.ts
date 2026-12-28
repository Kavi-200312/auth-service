import { SetMetadata, type CustomDecorator } from '@nestjs/common';
import { METADATA_KEYS } from '../constants/auth.constants';

export const SkipCsrf = (): CustomDecorator<string> => SetMetadata(METADATA_KEYS.SKIP_CSRF, true);
