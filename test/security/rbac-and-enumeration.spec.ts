import { Controller, Get, Put, type INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_GUARD } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import type { Prisma } from '@prisma/client';
import { Writable } from 'node:stream';
import pino from 'pino';
import request from 'supertest';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { PERMISSION_CODES, PERMISSION_EFFECT, SCOPE_CODES } from '../../src/common/constants/rbac.constants';
import { REDIS_KEYS } from '../../src/common/constants/redis.constants';
import { RequirePermissions } from '../../src/common/decorators/require-permissions.decorator';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { PermissionGuard } from '../../src/common/guards/permission.guard';
import type { AuthenticatedUser, RequestWithUser } from '../../src/common/types/auth.types';
import { AppConfigService } from '../../src/config/config.service';
import { PINO_REDACT_PATHS } from '../../src/infrastructure/logger/logger.module';
import { InMemoryMailerAdapter } from '../../src/infrastructure/mailer/in-memory-mailer.adapter';
import { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { AuthRepository } from '../../src/modules/auth/auth.repository';
import { AuthService } from '../../src/modules/auth/auth.service';
import { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';
import { PasswordService } from '../../src/modules/auth/services/password.service';
import { TokenService } from '../../src/modules/auth/services/token.service';
import { resolveEffectivePermissions } from '../../src/modules/rbac/permission-resolver';
import { RbacRepository } from '../../src/modules/rbac/rbac.repository';
import { RbacService } from '../../src/modules/rbac/rbac.service';
import { ScopeEvaluatorRegistry } from '../../src/modules/rbac/scope-evaluator.registry';
import { SessionsRepository } from '../../src/modules/sessions/sessions.repository';
import { SessionsService } from '../../src/modules/sessions/sessions.service';
import { UsersRepository } from '../../src/modules/users/users.repository';
import { UsersService } from '../../src/modules/users/users.service';

@Controller('api/v1')
class RbacProbeController {
  @Put('rbac/users/:id/roles')
  @RequirePermissions(PERMISSION_CODES.ROLES_MANAGE)
  assignRoles(): { ok: true } {
    return { ok: true };
  }

  @Get('audit-logs')
  @RequirePermissions(PERMISSION_CODES.AUDIT_READ)
  audit(): { ok: true } {
    return { ok: true };
  }
}

describe('Security: RBAC isolation, conflict resolution, enumeration safety, and Pino redaction', () => {
  const actorUser: AuthenticatedUser = {
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    sessionId: 'sess-current',
    tokenId: 'jti-1',
    roles: ['user'],
    tokenVersion: 1,
    issuedAt: Math.floor(Date.now() / 1000),
  };

  let app: INestApplication;
  const effectiveMap = new Map<string, Record<string, { scope: string; rank: number }>>();

  beforeAll(async () => {
    const rbacServiceMock = {
      getEffectivePermissions: jest.fn(async (userId: string) => effectiveMap.get(userId) ?? {}),
    };

    const moduleRef = await Test.createTestingModule({
      controllers: [RbacProbeController],
      providers: [
        { provide: RbacService, useValue: rbacServiceMock },
        { provide: APP_GUARD, useClass: PermissionGuard },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use((req: RequestWithUser, _res: unknown, next: () => void) => {
      req.user = actorUser;
      next();
    });
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    effectiveMap.clear();
  });

  it('denies privilege escalation when user lacks roles:manage (403 ERR_FORBIDDEN)', async () => {
    effectiveMap.set(actorUser.id, {
      [PERMISSION_CODES.USERS_READ]: { scope: SCOPE_CODES.OWN, rank: 10 },
    });

    const res = await request(app.getHttpServer())
      .put('/api/v1/rbac/users/target-id/roles')
      .expect(403);
    expect(res.body.error.code).toBe(ERROR_CODES.ERR_FORBIDDEN);
  });

  it('explicit deny beats all allow grants across multiple roles', async () => {
    const resolved = resolveEffectivePermissions([
      {
        roleName: 'manager',
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
      {
        roleName: 'restricted_auditor',
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.DENY,
        scopeCode: SCOPE_CODES.ALL,
        scopeRank: 100,
      },
      {
        roleName: 'user',
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
      {
        roleName: 'manager',
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
    ]);

    expect(resolved[PERMISSION_CODES.AUDIT_READ]).toBeUndefined();
    expect(resolved[PERMISSION_CODES.USERS_READ]).toEqual({
      scope: SCOPE_CODES.TEAM,
      rank: 20,
      matchedRole: 'manager',
    });

    effectiveMap.set(actorUser.id, resolved);
    const res = await request(app.getHttpServer()).get('/api/v1/audit-logs').expect(403);
    expect(res.body.error.code).toBe(ERROR_CODES.ERR_FORBIDDEN);
  });

  it('denies cross-team manager session revocation with 403 ERR_FORBIDDEN', async () => {
    const sessionsService = new SessionsService(
      {
        runInTransaction: async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>) =>
          fn({} as Prisma.TransactionClient),
      } as unknown as PrismaService,
      { setEx: jest.fn() } as unknown as RedisService,
      {
        findActiveSessionById: jest.fn(async () => ({
          id: 'sess-other-team',
          userId: 'user-other-team',
        })),
        revokeSessionChain: jest.fn(),
      } as unknown as SessionsRepository,
    );

    await expect(
      sessionsService.revokeSession('manager-1', 'sess-other-team', 'admin_revoke', {
        targetScope: SCOPE_CODES.TEAM,
        allowedUserIds: ['manager-1', 'teammate-1'],
      }),
    ).rejects.toMatchObject({ code: ERROR_CODES.ERR_FORBIDDEN });
  });

  it('changePassword preserves caller session and denylists only revoked other sessions', async () => {
    const passwordService = new PasswordService();
    const currentHash = await passwordService.hash('OldPass!2026');
    const setMock = jest.fn();
    const setExMock = jest.fn();
    const execMock = jest.fn(async () => [[null, 'OK']]);

    const usersService = new UsersService(
      {
        runInTransaction: async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>) =>
          fn({} as Prisma.TransactionClient),
      } as unknown as PrismaService,
      {
        getClient: () => ({
          pipeline: () => ({
            set: setMock,
            exec: execMock,
          }),
        }),
        setEx: setExMock,
      } as unknown as RedisService,
      {
        findPasswordStateById: jest.fn(async () => ({ passwordHash: currentHash })),
        updatePasswordAndBumpVersion: jest.fn(async () => undefined),
        revokeOtherActiveSessions: jest.fn(async () => ['sess-other-1', 'sess-other-2']),
      } as unknown as UsersRepository,
      {} as RbacService,
      {} as ScopeEvaluatorRegistry,
    );

    await usersService.changePassword(actorUser, {
      currentPassword: 'OldPass!2026',
      newPassword: 'NewStrongPass!2026',
    });

    expect(setExMock).not.toHaveBeenCalled();
    expect(setMock).toHaveBeenCalledWith(
      REDIS_KEYS.revokedSession('sess-other-1'),
      '1',
      'EX',
      expect.any(Number),
    );
    expect(setMock).toHaveBeenCalledWith(
      REDIS_KEYS.revokedSession('sess-other-2'),
      '1',
      'EX',
      expect.any(Number),
    );
    expect(setMock).not.toHaveBeenCalledWith(
      REDIS_KEYS.revokedSession(actorUser.sessionId),
      expect.anything(),
      expect.anything(),
      expect.anything(),
    );
  });

  it('deduplicates duplicate UUIDs in setUserRoles and setTeamMembers cleanly', async () => {
    const roleId = '11111111-1111-4111-8111-111111111111';
    const memberId = '22222222-2222-4222-8222-222222222222';
    const replaceUserRoles = jest.fn(async () => undefined);
    const replaceTeamMembers = jest.fn(async () => undefined);

    const rbacService = new RbacService(
      {
        runInTransaction: async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>) =>
          fn({} as Prisma.TransactionClient),
      } as unknown as PrismaService,
      { del: jest.fn(async () => 1) } as unknown as RedisService,
      {
        userExists: jest.fn(async () => true),
        findExistingRoleIds: jest.fn(async (ids: string[]) => ids),
        replaceUserRoles,
        findTeamIdById: jest.fn(async () => 'team-1'),
        findExistingUserIds: jest.fn(async (ids: string[]) => ids),
        replaceTeamMembers,
      } as unknown as RbacRepository,
      {} as ScopeEvaluatorRegistry,
    );

    const roleResult = await rbacService.setUserRoles(
      actorUser.id,
      { roleIds: [roleId, roleId] },
      'admin-1',
    );
    expect(roleResult.roleIds).toEqual([roleId]);
    expect(replaceUserRoles).toHaveBeenCalledWith(actorUser.id, [roleId], 'admin-1', expect.anything());

    const teamResult = await rbacService.setTeamMembers('team-1', {
      userIds: [memberId, memberId],
    });
    expect(teamResult.userIds).toEqual([memberId]);
    expect(replaceTeamMembers).toHaveBeenCalledWith('team-1', [memberId], expect.anything());
  });

  it('returns identical error on unknown email vs wrong password and identical 202 payload on forgotPassword', async () => {
    const passwordService = new PasswordService();
    const realHash = await passwordService.hash('RealPass!2026');
    const mailer = new InMemoryMailerAdapter();

    const authService = new AuthService(
      { appBaseUrl: 'http://localhost:3000' } as AppConfigService,
      {
        runInTransaction: async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>) =>
          fn({} as Prisma.TransactionClient),
      } as unknown as PrismaService,
      {} as RedisService,
      mailer,
      {
        findUserByEmail: jest.fn(async (email: string) =>
          email === 'known@example.com'
            ? {
                id: 'u-known',
                email,
                passwordHash: realHash,
                displayName: 'Known',
                status: 'active',
                emailVerifiedAt: new Date(),
                tokenVersion: 1,
                roles: ['user'],
              }
            : null,
        ),
        invalidateUserVerificationTokens: jest.fn(async () => undefined),
        createVerificationToken: jest.fn(async () => undefined),
      } as unknown as AuthRepository,
      {} as SessionsRepository,
      passwordService,
      {} as JwtKeyService,
      new TokenService(),
    );

    let unknownErr: { code: string; message: string } | undefined;
    let wrongPassErr: { code: string; message: string } | undefined;
    try {
      await authService.login(
        { email: 'nobody@example.com', password: 'WrongPassword!1' },
        { ipAddress: '127.0.0.1', userAgent: 'jest' },
      );
    } catch (error) {
      unknownErr = error as { code: string; message: string };
    }
    try {
      await authService.login(
        { email: 'known@example.com', password: 'WrongPassword!1' },
        { ipAddress: '127.0.0.1', userAgent: 'jest' },
      );
    } catch (error) {
      wrongPassErr = error as { code: string; message: string };
    }

    expect(unknownErr?.code).toBe(ERROR_CODES.ERR_INVALID_CREDENTIALS);
    expect(wrongPassErr?.code).toBe(ERROR_CODES.ERR_INVALID_CREDENTIALS);
    expect(unknownErr?.message).toBe(wrongPassErr?.message);

    const forgotUnknown = await authService.forgotPassword({ email: 'nobody@example.com' });
    const forgotKnown = await authService.forgotPassword({ email: 'known@example.com' });
    expect(forgotUnknown).toEqual(forgotKnown);
    expect(mailer.getSentMessages()).toHaveLength(1);
  });

  it('redacts all configured secrets, cookies, passwords, and tokens in Pino output', () => {
    const chunks: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        chunks.push(String(chunk));
        callback();
      },
    });
    const logger = pino(
      { redact: { paths: [...PINO_REDACT_PATHS], censor: '[REDACTED]' } },
      destination,
    );

    logger.info({
      req: {
        headers: {
          authorization: 'Bearer secret-jwt',
          cookie: 'refresh_token=secret-refresh',
        },
        body: {
          password: 'secret-password',
          currentPassword: 'secret-current-password',
          newPassword: 'secret-new-password',
          token: 'secret-token',
          refreshToken: 'secret-body-refresh',
        },
      },
      res: {
        headers: {
          'set-cookie': ['access_token=secret-set-cookie'],
        },
      },
      oidc: {
        codeVerifier: 'secret-pkce-verifier',
        clientSecret: 'secret-client-secret',
        apiKey: 'secret-api-key',
      },
    });

    const output = chunks.join('');
    for (const leaked of [
      'secret-jwt',
      'secret-refresh',
      'secret-password',
      'secret-current-password',
      'secret-new-password',
      'secret-token',
      'secret-body-refresh',
      'secret-set-cookie',
      'secret-pkce-verifier',
      'secret-client-secret',
      'secret-api-key',
    ]) {
      expect(output).not.toContain(leaked);
    }
    expect(output).toContain('[REDACTED]');
  });
});
