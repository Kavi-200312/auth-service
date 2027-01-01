import type { AppConfigService } from '../../src/config/config.service';
import type { MailerPort } from '../../src/infrastructure/mailer/mailer.port';
import type { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import type { RedisService } from '../../src/infrastructure/redis/redis.service';
import type { AuthRepository } from '../../src/modules/auth/auth.repository';
import { AuthService } from '../../src/modules/auth/auth.service';
import type { UserAuthRecord } from '../../src/modules/auth/auth.types';
import type { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';
import type { PasswordService } from '../../src/modules/auth/services/password.service';
import { TokenService } from '../../src/modules/auth/services/token.service';
import type { SessionsRepository } from '../../src/modules/sessions/sessions.repository';

describe('resend verification', () => {
  const user: UserAuthRecord = { id: 'user-1', email: 'alice@example.com', displayName: 'Alice', passwordHash: null, status: 'active', emailVerifiedAt: null, tokenVersion: 0, roles: ['user'] };

  function harness(account: UserAuthRecord | null) {
    const repo = { findUserByEmail: jest.fn().mockResolvedValue(account), createVerificationToken: jest.fn().mockResolvedValue(undefined) };
    const mailer = { send: jest.fn().mockResolvedValue(undefined) };
    const service = new AuthService({ appBaseUrl: 'http://localhost:3000' } as AppConfigService, {} as PrismaService, {} as RedisService, mailer as unknown as MailerPort, repo as unknown as AuthRepository, {} as SessionsRepository, {} as PasswordService, {} as JwtKeyService, new TokenService());
    return { service, repo, mailer };
  }

  it('sends a fresh verification link and stores only its hash', async () => {
    const h = harness(user);
    const start = Date.now();
    await h.service.resendVerification({ email: ' Alice@Example.com ' });
    expect(h.repo.findUserByEmail).toHaveBeenCalledWith('alice@example.com');
    const message = h.mailer.send.mock.calls[0][0];
    const raw = new URL(message.text.match(/https?:\/\/\S+/)[0]).searchParams.get('token');
    const stored = h.repo.createVerificationToken.mock.calls[0][0];
    expect(raw).toBeTruthy();
    expect(stored.tokenHash).toBe(new TokenService().hashOpaqueToken(raw!));
    expect(stored.expiresAt.getTime()).toBeGreaterThanOrEqual(start + 24 * 60 * 60 * 1000);
    expect(stored.type).toBe('email_verify');
  });

  it.each([null, { ...user, emailVerifiedAt: new Date() }, { ...user, status: 'suspended' as const }])('returns a generic response without sending for ineligible accounts', async (account) => {
    const h = harness(account);
    expect(await h.service.resendVerification({ email: 'alice@example.com' })).toEqual({ message: 'If the account is eligible, a verification email has been sent' });
    expect(h.mailer.send).not.toHaveBeenCalled();
    expect(h.repo.createVerificationToken).not.toHaveBeenCalled();
  });

  it('does not expose delivery failures to the requester', async () => {
    const h = harness(user);
    h.mailer.send.mockRejectedValue(new Error('delivery failed'));
    await expect(h.service.resendVerification({ email: user.email })).resolves.toEqual({ message: 'If the account is eligible, a verification email has been sent' });
  });
});
