import { SetMetadata, type CustomDecorator } from '@nestjs/common';
import { METADATA_KEYS } from '../constants/auth.constants';

export const Public = (): CustomDecorator<string> => SetMetadata(METADATA_KEYS.IS_PUBLIC, true);
