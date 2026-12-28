import { PasswordService } from '../../src/modules/auth/services/password.service';

describe('PasswordService', () => {
  const passwordService = new PasswordService();

  it('hashes passwords with Argon2id and configured cost parameters', async () => {
    const hash = await passwordService.hash('StrongP@ssword123!');

    expect(hash).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
  });

  it('verifies matching password and rejects wrong password', async () => {
    const hash = await passwordService.hash('CorrectHorseBatteryStaple!');

    await expect(passwordService.verify(hash, 'CorrectHorseBatteryStaple!')).resolves.toBe(true);
    await expect(passwordService.verify(hash, 'WrongPassword!')).resolves.toBe(false);
  });

  it('returns false for malformed hash strings instead of throwing', async () => {
    await expect(passwordService.verify('not-a-valid-argon2-hash', 'anything')).resolves.toBe(false);
  });
});
