import { Injectable } from '@nestjs/common';
import { createHash, randomBytes } from 'crypto';
import { TOKEN_BYTES } from '../../../common/constants/auth.constants';

@Injectable()
export class TokenService {
  generateOpaqueToken(byteLength: number = TOKEN_BYTES.REFRESH): string {
    return randomBytes(byteLength).toString('base64url');
  }

  generateCsrfToken(): string {
    return this.generateOpaqueToken(TOKEN_BYTES.CSRF);
  }

  hashOpaqueToken(rawToken: string): string {
    return createHash('sha256').update(rawToken, 'utf8').digest('hex');
  }
}
