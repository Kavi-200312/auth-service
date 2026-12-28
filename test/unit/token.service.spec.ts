import { createHash } from 'crypto';
import { TokenService } from '../../src/modules/auth/services/token.service';

describe('TokenService', () => {
  const tokenService = new TokenService();

  it('generates unique 32-byte base64url opaque tokens', () => {
    const first = tokenService.generateOpaqueToken();
    const second = tokenService.generateOpaqueToken();

    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(second).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(first).not.toBe(second);
  });

  it('supports custom byte lengths for opaque tokens', () => {
    const token = tokenService.generateOpaqueToken(16);
    expect(Buffer.from(token, 'base64url')).toHaveLength(16);
  });

  it('hashes opaque tokens to lowercase SHA-256 hex digest', () => {
    const raw = 'example-opaque-token';
    const expected = createHash('sha256').update(raw, 'utf8').digest('hex');
    const digest = tokenService.hashOpaqueToken(raw);

    expect(digest).toBe(expected);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
  });
});
