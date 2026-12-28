import { Logger } from '@nestjs/common';
import { AUDIT_ACTIONS } from '../../src/common/constants/audit.constants';
import { sanitizeAuditMetadata } from '../../src/modules/audit/audit-metadata.util';
import type { AuditRepository } from '../../src/modules/audit/audit.repository';
import { AuditService } from '../../src/modules/audit/audit.service';
import type { AuditLogRecord } from '../../src/modules/audit/audit.types';
import { listAuditLogsSchema } from '../../src/modules/audit/dto/list-audit-logs.dto';

function makeRecord(id: bigint): AuditLogRecord {
  return {
    id,
    actorId: '11111111-1111-4111-8111-111111111111',
    targetId: null,
    action: AUDIT_ACTIONS.LOGIN_SUCCESS,
    ipAddress: '127.0.0.1',
    userAgent: 'jest',
    requestId: 'req-1',
    metadata: { provider: 'password' },
    createdAt: new Date('2026-01-01T00:00:00.000Z'),
  };
}

describe('AuditService', () => {
  it('recursively strips sensitive keys from metadata while preserving safe fields', () => {
    const metadata = {
      provider: 'google',
      password: 'plain-password',
      passwordHash: 'argon2id-hash',
      token: 'raw-token',
      refreshToken: 'raw-refresh',
      codeVerifier: 'pkce-verifier',
      secret: 'top-secret',
      authorization: 'Bearer jwt',
      cookie: 'access_token=abc',
      nested: {
        roleName: 'manager',
        refresh_token: 'nested-refresh',
        code_verifier: 'nested-verifier',
        headers: {
          'Set-Cookie': 'session=xyz',
          api_key: 'sk_live_123',
          safeHeader: 'ok',
        },
      },
      items: [
        { label: 'keep', clientSecret: 'drop' },
        'value',
      ],
    };

    const sanitized = sanitizeAuditMetadata(metadata);
    expect(sanitized).toEqual({
      provider: 'google',
      nested: {
        roleName: 'manager',
        headers: {
          safeHeader: 'ok',
        },
      },
      items: [{ label: 'keep' }, 'value'],
    });
  });

  it('handles circular references safely without throwing', () => {
    const circular: Record<string, unknown> = { safe: true };
    circular.self = circular;

    expect(sanitizeAuditMetadata(circular)).toEqual({ safe: true });
  });

  it('swallows DB write failures loudly without breaking committed auth flows', async () => {
    const errorSpy = jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const repository = {
      create: jest.fn().mockRejectedValue(new Error('DB connection lost')),
      findManyKeyset: jest.fn(),
    } as unknown as AuditRepository;
    const service = new AuditService(repository);

    await expect(
      service.record({
        actorId: '11111111-1111-4111-8111-111111111111',
        action: AUDIT_ACTIONS.LOGIN_SUCCESS,
        requestId: 'req-42',
        ipAddress: '1'.repeat(100),
        userAgent: 'a'.repeat(700),
        metadata: { password: 'secret', method: 'password' },
      }),
    ).resolves.toBeUndefined();

    expect(repository.create).toHaveBeenCalledWith(
      expect.objectContaining({
        ipAddress: '1'.repeat(45),
        userAgent: 'a'.repeat(512),
        metadata: { method: 'password' },
      }),
    );
    expect(errorSpy).toHaveBeenCalledTimes(1);
    errorSpy.mockRestore();
  });

  it('builds nextCursor when repository returns more than limit rows', async () => {
    const repository = {
      create: jest.fn(),
      findManyKeyset: jest.fn().mockResolvedValue([
        makeRecord(105n),
        makeRecord(104n),
        makeRecord(103n),
      ]),
    } as unknown as AuditRepository;
    const service = new AuditService(repository);

    const result = await service.list({ limit: 2, cursor: 110n });

    expect(repository.findManyKeyset).toHaveBeenCalledWith({ limit: 2, cursor: 110n });
    expect(result.data).toHaveLength(2);
    expect(result.data.map((item) => item.id)).toEqual(['105', '104']);
    expect(result.nextCursor).toBe('104');
  });

  it('returns null nextCursor when repository returns limit or fewer rows', async () => {
    const repository = {
      create: jest.fn(),
      findManyKeyset: jest.fn().mockResolvedValue([makeRecord(10n), makeRecord(9n)]),
    } as unknown as AuditRepository;
    const service = new AuditService(repository);

    const result = await service.list({ limit: 2 });

    expect(result.data).toHaveLength(2);
    expect(result.nextCursor).toBeNull();
  });

  it('clamps list limit to AUDIT_MAX_LIMIT (100)', async () => {
    const repository = {
      create: jest.fn(),
      findManyKeyset: jest.fn().mockResolvedValue([]),
    } as unknown as AuditRepository;
    const service = new AuditService(repository);

    await service.list({ limit: 500 });

    expect(repository.findManyKeyset).toHaveBeenCalledWith({ limit: 100 });
  });

  it('validates list audit log query schema bounds', () => {
    expect(listAuditLogsSchema.parse({ cursor: '42', limit: '25' })).toEqual({
      cursor: '42',
      limit: 25,
    });
    expect(listAuditLogsSchema.safeParse({ cursor: '0' }).success).toBe(false);
    expect(listAuditLogsSchema.safeParse({ limit: 101 }).success).toBe(false);
    expect(listAuditLogsSchema.safeParse({ actorId: 'not-a-uuid' }).success).toBe(false);
  });
});
